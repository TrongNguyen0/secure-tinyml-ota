"""fota (phase 2): signed device requests, staged rollouts, telemetry with fault types, events, dashboard.

Runs as a pi-server project behind Caddy at /fota/. Update payloads are static files served by Caddy; manifests are
COSE-signed offline, so this app only decides WHO gets WHICH signed manifest and never holds a signing key.

Channels per (class, type):
    artifacts/<class>/<type>.cose                 stable: what every device gets
    artifacts/<class>/candidates/<file>.cose      candidate of an active rollout: offered to a deterministic
                                                  percentage (and optional group) of devices; halted automatically
                                                  when too many of them fail, or promoted: then it is stable for all
                                                  (the newer of the stable file and the last promoted candidate)
"""
import hashlib
import hmac
import html
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Annotated, Literal

import cbor2
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field

from . import reqsig
from .bodylog import BodyLog

DB_PATH = Path(os.getenv("FOTA_DB", "data/fota.db"))
ARTIFACTS = Path(os.getenv("FOTA_ARTIFACTS", "artifacts"))
RETENTION_DAYS = int(os.getenv("FOTA_RETENTION_DAYS", "30"))
TYPES = ("firmware", "model", "node")
EVENT_KIND = {"firmware": "fw_update", "model": "model_update", "node": "node_update"}
FAILED = ("rejected", "failed", "rolled_back")

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, fingerprint TEXT NOT NULL, last_counter INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0, grp TEXT NOT NULL DEFAULT '', dev_class TEXT NOT NULL DEFAULT 'vibe-s3',
    node_class TEXT NOT NULL DEFAULT 'stm32-l476', created REAL NOT NULL, last_seen REAL, fw_seq INTEGER,
    model_seq INTEGER, model_version TEXT, calibrated INTEGER);
CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, ts REAL NOT NULL, uptime_s INTEGER, fw_seq INTEGER,
    model_seq INTEGER, windows INTEGER, anomalies INTEGER, score_avg REAL, score_max REAL, threshold REAL,
    rssi INTEGER, heap INTEGER, dropped INTEGER, proc_us INTEGER, faults TEXT);
CREATE INDEX IF NOT EXISTS telemetry_dev_ts ON telemetry(device_id, ts);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, ts REAL NOT NULL, kind TEXT, seq INTEGER, result TEXT,
    reason TEXT, duration_ms INTEGER);
CREATE TABLE IF NOT EXISTS rollouts (
    id INTEGER PRIMARY KEY, type TEXT NOT NULL, dev_class TEXT NOT NULL, file TEXT NOT NULL, seq INTEGER NOT NULL,
    version TEXT, percent INTEGER NOT NULL, grp TEXT NOT NULL DEFAULT '', halt_ratio REAL NOT NULL,
    min_samples INTEGER NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, note TEXT,
    after_event INTEGER NOT NULL DEFAULT 0);  -- only events with a larger id count for this rollout
"""


def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    return con


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db() as con:
        con.executescript(SCHEMA)
        con.execute("DELETE FROM telemetry WHERE ts < ?", (time.time() - RETENTION_DAYS * 86400,))


def fingerprint(pem: str) -> str:
    """Same as the device shows: first 8 bytes of sha256(public key DER), hex."""
    from cryptography.hazmat.primitives import serialization
    der = reqsig.load_device_key(pem).public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def enroll(device_id: str, pem: str, grp: str = "", dev_class: str = "vibe-s3", node_class: str = "stm32-l476") -> str:
    fp = fingerprint(pem)  # validates the key
    with db() as con:
        con.execute("INSERT INTO devices (id, pubkey, fingerprint, grp, dev_class, node_class, created) "
                    "VALUES (?,?,?,?,?,?,?)", (device_id, pem, fp, grp, dev_class, node_class, time.time()))
    return fp


app = FastAPI(title="fota", docs_url=None, redoc_url=None, openapi_url=None)
if os.getenv("LOG_BODY") == "1":
    app.add_middleware(BodyLog)
init_db()


@app.exception_handler(RequestValidationError)
async def invalid_request(_, exc: RequestValidationError):
    # FastAPI's default echoes the input back; NaN in it would crash the JSON encoder (500).
    return JSONResponse({"detail": [{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()]}, 422)


async def device(request: Request) -> sqlite3.Row:
    """Signed request: X-Device-Id, X-Counter (strictly increasing per device), X-Signature over the canonical
    string (core/reqsig.h). Fails closed; the counter is advanced atomically so a replay is always refused."""
    h = request.headers
    dev_id, counter, sig = h.get("x-device-id", ""), h.get("x-counter", ""), h.get("x-signature", "")
    if not (dev_id and counter.isdigit() and sig and len(dev_id) <= 32 and len(counter) <= 20 and len(sig) <= 128):
        raise HTTPException(401, "unsigned request")
    path = request.url.path.removeprefix(request.scope.get("root_path", ""))
    body = await request.body()
    with db() as con:
        row = con.execute("SELECT * FROM devices WHERE id = ?", (dev_id,)).fetchone()
        if not row or row["revoked"] or not reqsig.verify(row["pubkey"], request.method, path, int(counter), body, sig):
            raise HTTPException(401, "bad device signature")
        if con.execute("UPDATE devices SET last_counter=? WHERE id=? AND last_counter < ?",
                       (int(counter), dev_id, int(counter))).rowcount != 1:
            raise HTTPException(401, "replayed request (counter not increasing)")
    return row


basic = HTTPBasic()


def admin(cred: HTTPBasicCredentials = Depends(basic)) -> None:
    password = os.getenv("FOTA_ADMIN_PASSWORD", "")
    if not password:
        raise HTTPException(503, "dashboard disabled: set FOTA_ADMIN_PASSWORD in .env")
    if not (hmac.compare_digest(cred.username.encode(), b"admin")
            and hmac.compare_digest(cred.password.encode(), password.encode())):
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Basic"})


# ---- staged rollouts -----------------------------------------------------------------------------------------

def selected(device_id: str, rollout: sqlite3.Row, grp: str) -> bool:
    """Deterministic: the same device stays in (or out of) a rollout, and a larger percentage keeps earlier picks."""
    if rollout["grp"] and rollout["grp"] != grp:
        return False
    bucket = int.from_bytes(hashlib.sha256(f"{rollout['id']}:{device_id}".encode()).digest()[:4], "big") % 100
    return bucket < rollout["percent"]


def seq_of(path: Path) -> int:
    """seq of a manifest file, only to choose between channels (devices verify the signature themselves)."""
    try:
        obj = cbor2.loads(path.read_bytes())
        return int(cbor2.loads((obj.value if isinstance(obj, cbor2.CBORTag) else obj)[2])[4])
    except Exception:  # noqa: BLE001 - unreadable: never preferred
        return -1


def offer(con, dev: sqlite3.Row, kind: str) -> Path | None:
    dev_class = dev["node_class"] if kind == "node" else dev["dev_class"]
    r = con.execute("SELECT * FROM rollouts WHERE type=? AND dev_class=? AND status='active' ORDER BY id DESC LIMIT 1",
                    (kind, dev_class)).fetchone()
    if r and selected(dev["id"], r, dev["grp"]):
        return ARTIFACTS / dev_class / "candidates" / r["file"]
    # Stable = the newer of the published stable file and the last promoted rollout. Promoting only changes the
    # database: the app never writes artifacts/ (mounted read-only).
    options = []
    stable = ARTIFACTS / dev_class / f"{kind}.cose"
    if stable.exists():
        options.append((seq_of(stable), stable))
    done = con.execute("SELECT * FROM rollouts WHERE type=? AND dev_class=? AND status='done' ORDER BY id DESC LIMIT 1",
                       (kind, dev_class)).fetchone()
    if done and (ARTIFACTS / dev_class / "candidates" / done["file"]).exists():
        options.append((done["seq"], ARTIFACTS / dev_class / "candidates" / done["file"]))
    return max(options, key=lambda o: o[0])[1] if options else None


def rollout_stats(con, r: sqlite3.Row) -> tuple[int, int]:
    """(devices that tried, devices whose latest attempt failed) for the rollout's seq. Events are selected by id,
    not time: wall clocks jump (NTP, VM resync), autoincrement ids do not."""
    rows = con.execute("SELECT device_id, result FROM events WHERE kind=? AND seq=? AND id>? ORDER BY id",
                       (EVENT_KIND[r["type"]], r["seq"], r["after_event"])).fetchall()
    latest = {row["device_id"]: row["result"] for row in rows}
    return len(latest), sum(1 for res in latest.values() if res in FAILED)


def maybe_halt(con, kind: str, seq: int) -> None:
    for r in con.execute("SELECT * FROM rollouts WHERE status='active'").fetchall():
        if EVENT_KIND[r["type"]] != kind or r["seq"] != seq:
            continue
        tried, failed = rollout_stats(con, r)
        if tried >= r["min_samples"] and failed / tried >= r["halt_ratio"]:
            con.execute("UPDATE rollouts SET status='halted', note=? WHERE id=?",
                        (f"auto-halted: {failed}/{tried} devices failed", r["id"]))


# ---- device API ----------------------------------------------------------------------------------------------

Finite = Annotated[float, Field(allow_inf_nan=False)]
Label = Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{1,15}$")]


class Telemetry(BaseModel):
    uptime_s: int = Field(ge=0)
    fw_seq: int = Field(ge=0)
    model_seq: int = Field(ge=0)
    model_version: str = Field("", max_length=24)
    windows: int = Field(ge=0)
    anomalies: int = Field(ge=0)
    score_avg: Finite
    score_max: Finite
    threshold: Finite
    rssi: int = Field(ge=-127, le=0)
    heap: int = Field(ge=0)
    dropped: int = Field(ge=0)
    proc_us: int = Field(0, ge=0)
    calibrated: bool = False
    faults: dict[Label, Annotated[int, Field(ge=0)]] = Field(default_factory=dict, max_length=17)


class Event(BaseModel):
    kind: Literal["model_update", "fw_update", "node_update", "boot", "calibration", "drift"]
    seq: int = Field(ge=0)
    result: Literal["ok", "rejected", "failed", "rolled_back"]
    reason: str = Field("", max_length=48)
    duration_ms: int = Field(0, ge=0)


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/api/v1/update/{kind}")
def update(kind: Literal["firmware", "model", "node"], dev: sqlite3.Row = Depends(device)):
    with db() as con:
        path = offer(con, dev, kind)
    if not path or not path.exists():
        return Response(status_code=204)
    return Response(path.read_bytes(), media_type="application/cose")


@app.post("/api/v1/telemetry")
def telemetry(t: Telemetry, dev: sqlite3.Row = Depends(device)):
    now = time.time()
    with db() as con:
        con.execute("INSERT INTO telemetry (device_id, ts, uptime_s, fw_seq, model_seq, windows, anomalies, score_avg, "
                    "score_max, threshold, rssi, heap, dropped, proc_us, faults) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (dev["id"], now, t.uptime_s, t.fw_seq, t.model_seq, t.windows, t.anomalies, t.score_avg,
                     t.score_max, t.threshold, t.rssi, t.heap, t.dropped, t.proc_us, json.dumps(t.faults)))
        con.execute("UPDATE devices SET last_seen=?, fw_seq=?, model_seq=?, model_version=?, calibrated=? WHERE id=?",
                    (now, t.fw_seq, t.model_seq, t.model_version, int(t.calibrated), dev["id"]))
    return {"ok": True}


@app.post("/api/v1/events")
def events(e: Event, dev: sqlite3.Row = Depends(device)):
    with db() as con:
        con.execute("INSERT INTO events (device_id, ts, kind, seq, result, reason, duration_ms) VALUES (?,?,?,?,?,?,?)",
                    (dev["id"], time.time(), e.kind, e.seq, e.result, e.reason, e.duration_ms))
        maybe_halt(con, e.kind, e.seq)
    return {"ok": True}


# ---- admin views ---------------------------------------------------------------------------------------------

@app.get("/api/v1/devices", dependencies=[Depends(admin)])
def devices_json():
    with db() as con:
        return [{k: r[k] for k in r.keys() if k != "pubkey"} for r in con.execute("SELECT * FROM devices ORDER BY id")]


@app.get("/api/v1/rollouts", dependencies=[Depends(admin)])
def rollouts_json():
    with db() as con:
        out = []
        for r in con.execute("SELECT * FROM rollouts ORDER BY id DESC").fetchall():
            tried, failed = rollout_stats(con, r)
            out.append(dict(r) | {"tried": tried, "failed": failed})
        return out


def published() -> list[dict]:
    """Manifests offered to devices (display only; devices verify the signatures themselves)."""
    out = []
    for path in sorted(ARTIFACTS.glob("*/*.cose")) + sorted(ARTIFACTS.glob("*/candidates/*.cose")):
        try:
            obj = cbor2.loads(path.read_bytes())
            m = cbor2.loads((obj.value if isinstance(obj, cbor2.CBORTag) else obj)[2])
            info = {"seq": m.get(4), "version": m.get(5), "size": m.get(6), "delta": 11 in m}
        except Exception:  # noqa: BLE001 - shown as unreadable, devices would reject it too
            info = {"seq": "?", "version": "unreadable", "size": "?", "delta": False}
        out.append({"path": path.relative_to(ARTIFACTS).as_posix(), **info})
    return out


def sparkline(points, width=360, height=60) -> str:
    if not points:
        return '<span class="muted">no data</span>'
    top = max(max(s for s, _ in points), max(t for _, t in points)) * 1.1 or 1
    step = width / max(len(points) - 1, 1)
    y = lambda v: height - v / top * height  # noqa: E731
    line = " ".join(f"{i * step:.1f},{y(s):.1f}" for i, (s, _) in enumerate(points))
    dots = "".join(f'<circle cx="{i * step:.1f}" cy="{y(s):.1f}" r="2" fill="#d33"/>'
                   for i, (s, t) in enumerate(points) if s > t)
    return (f'<svg width="{width}" height="{height}" role="img" aria-label="anomaly score">'
            f'<line x1="0" x2="{width}" y1="{y(points[-1][1]):.1f}" y2="{y(points[-1][1]):.1f}" stroke="#999" '
            f'stroke-dasharray="4"/><polyline points="{line}" fill="none" stroke="#36c" stroke-width="1.5"/>{dots}</svg>')


def ago(ts) -> str:
    if not ts:
        return "never"
    s = int(time.time() - ts)
    return f"{s}s ago" if s < 120 else f"{s // 60}m ago" if s < 7200 else f"{s // 3600}h ago"


@app.get("/", response_class=HTMLResponse, dependencies=[Depends(admin)])
def dashboard():
    e = html.escape
    hour = time.time() - 3600
    with db() as con:
        rows = []
        for d in con.execute("SELECT * FROM devices ORDER BY id").fetchall():
            pts = con.execute("SELECT score_max, threshold FROM telemetry WHERE device_id=? ORDER BY ts DESC LIMIT 360",
                              (d["id"],)).fetchall()[::-1]
            h = con.execute("SELECT COALESCE(SUM(anomalies),0), COALESCE(SUM(windows),0), COALESCE(SUM(dropped),0), "
                            "AVG(NULLIF(proc_us,0)) FROM telemetry WHERE device_id=? AND ts>?", (d["id"], hour)).fetchone()
            faults: dict[str, int] = {}
            for (f,) in con.execute("SELECT faults FROM telemetry WHERE device_id=? AND ts>?", (d["id"], hour)):
                for k, v in json.loads(f or "{}").items():
                    faults[k] = faults.get(k, 0) + v
            drift = con.execute("SELECT 1 FROM events WHERE device_id=? AND kind='drift' AND ts > COALESCE((SELECT "
                                "MAX(ts) FROM events WHERE device_id=? AND kind IN ('calibration','model_update') AND "
                                "result='ok'), 0)", (d["id"], d["id"])).fetchone()
            fault_txt = ", ".join(f"{e(k)} {v}" for k, v in sorted(faults.items()) if v) or "-"
            rows.append(
                f"<tr><td>{e(d['id'])}{' (revoked)' if d['revoked'] else ''}<br><small class=muted>"
                f"{e(d['fingerprint'])} {e(d['grp'])}</small></td><td>{ago(d['last_seen'])}</td>"
                f"<td>{d['fw_seq'] or '-'}</td><td>{d['model_seq'] or '-'} {e(d['model_version'] or '')}"
                f"{' <b>cal</b>' if d['calibrated'] else ''}{' <b class=warn>drift</b>' if drift else ''}</td>"
                f"<td>{h[0]} / {h[1]}</td><td>{fault_txt}</td><td>{h[2]}</td>"
                f"<td>{f'{h[3] / 1000:.1f} ms' if h[3] else '-'}</td><td>{sparkline([(p[0], p[1]) for p in pts])}</td></tr>")
        ro_rows = []
        for r in con.execute("SELECT * FROM rollouts ORDER BY id DESC LIMIT 20").fetchall():
            tried, failed = rollout_stats(con, r)
            ro_rows.append(f"<tr class='{e(r['status'])}'><td>{r['id']}</td><td>{e(r['type'])} {e(r['dev_class'])}</td>"
                           f"<td>{r['seq']} {e(r['version'] or '')}</td><td>{r['percent']}% {e(r['grp'])}</td>"
                           f"<td>{e(r['status'])}</td><td>{failed}/{tried} failed (halt at {r['halt_ratio']:.0%}, "
                           f"min {r['min_samples']})</td><td>{e(r['note'] or '')}</td></tr>")
        evs = con.execute("SELECT * FROM events ORDER BY ts DESC LIMIT 50").fetchall()
    ev_rows = "".join(
        f"<tr class='{e(v['result'])}'><td>{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(v['ts']))}</td>"
        f"<td>{e(v['device_id'])}</td><td>{e(v['kind'])}</td><td>{v['seq']}</td><td>{e(v['result'])}</td>"
        f"<td>{e(v['reason'] or '')}</td><td>{v['duration_ms'] or ''}</td></tr>" for v in evs)
    pub_rows = "".join(f"<tr><td>{e(p['path'])}</td><td>{e(str(p['seq']))}</td><td>{e(str(p['version']))}</td>"
                       f"<td>{e(str(p['size']))}</td><td>{'yes' if p['delta'] else ''}</td></tr>" for p in published())
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="15">
<title>fota dashboard</title><style>
body{{font:14px system-ui,sans-serif;margin:16px;color:#222;background:#fff}}
table{{border-collapse:collapse;margin-bottom:24px;width:100%}}
th,td{{border-bottom:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:middle}}
.muted{{color:#888}} .warn{{color:#b60}} tr.rejected td,tr.failed td,tr.rolled_back td,tr.halted td{{color:#b00}}
tr.ok td:nth-child(5){{color:#070}} .scroll{{overflow-x:auto}}
@media (prefers-color-scheme:dark){{body{{background:#111;color:#ddd}} th,td{{border-color:#333}}}}
</style></head><body>
<h1>Devices</h1><div class="scroll"><table><tr><th>id</th><th>last seen</th><th>fw</th><th>model</th>
<th>anomalies/windows (1h)</th><th>faults (1h)</th><th>dropped (1h)</th><th>proc/window</th><th>score (last 360)</th></tr>
{''.join(rows) or '<tr><td colspan=9 class=muted>no devices: python -m app.admin enroll &lt;id&gt; &lt;pem&gt;</td></tr>'}
</table></div>
<h1>Rollouts</h1><div class="scroll"><table><tr><th>#</th><th>type</th><th>seq</th><th>scope</th><th>status</th>
<th>progress</th><th>note</th></tr>{''.join(ro_rows) or '<tr><td colspan=7 class=muted>none</td></tr>'}</table></div>
<h1>Published</h1><div class="scroll"><table><tr><th>file</th><th>seq</th><th>version</th><th>bytes</th><th>delta</th>
</tr>{pub_rows or '<tr><td colspan=5 class=muted>nothing published</td></tr>'}</table></div>
<h1>Events</h1><div class="scroll"><table><tr><th>time</th><th>device</th><th>kind</th><th>seq</th>
<th>result</th><th>reason</th><th>ms</th></tr>{ev_rows or '<tr><td colspan=7 class=muted>none yet</td></tr>'}
</table></div></body></html>"""
