"""fota: telemetry, update events and dashboard. Runs as a pi-server project behind Caddy at /fota/.

Update files are NOT served here: Caddy serves artifacts/ as static files, and this app never holds a signing key.
"""
import hashlib
import hmac
import html
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field

from .bodylog import BodyLog

DB_PATH = Path(os.getenv("FOTA_DB", "data/fota.db"))
ARTIFACTS = Path(os.getenv("FOTA_ARTIFACTS", "artifacts"))
RETENTION_DAYS = int(os.getenv("FOTA_RETENTION_DAYS", "30"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL, last_seen REAL, fw_seq INTEGER, model_seq INTEGER, model_version TEXT);
CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, ts REAL NOT NULL, uptime_s INTEGER, fw_seq INTEGER,
    model_seq INTEGER, windows INTEGER, anomalies INTEGER, score_avg REAL, score_max REAL, threshold REAL,
    rssi INTEGER, heap INTEGER, dropped INTEGER, proc_us INTEGER);
CREATE INDEX IF NOT EXISTS telemetry_dev_ts ON telemetry(device_id, ts);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, ts REAL NOT NULL, kind TEXT, seq INTEGER, result TEXT,
    reason TEXT, duration_ms INTEGER);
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
        if "proc_us" not in {r[1] for r in con.execute("PRAGMA table_info(telemetry)")}:
            con.execute("ALTER TABLE telemetry ADD COLUMN proc_us INTEGER")  # databases from before proc_us
        con.execute("DELETE FROM telemetry WHERE ts < ?", (time.time() - RETENTION_DAYS * 86400,))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def add_device(device_id: str) -> str:
    """Register a device and return its token (shown once; only the hash is stored)."""
    token = secrets.token_urlsafe(24)
    with db() as con:
        con.execute("INSERT INTO devices (id, token_sha256, created) VALUES (?, ?, ?)",
                    (device_id, token_hash(token), time.time()))
    return token


app = FastAPI(title="fota", docs_url=None, redoc_url=None, openapi_url=None)
if os.getenv("LOG_BODY") == "1":
    app.add_middleware(BodyLog)
init_db()


@app.exception_handler(RequestValidationError)
async def invalid_request(_, exc: RequestValidationError):
    # FastAPI's default echoes the input back; NaN in it would crash the JSON encoder (500).
    return JSONResponse({"detail": [{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()]}, 422)


def device(x_device_id: str = Header(..., pattern=r"^[A-Za-z0-9._-]{1,32}$"),
           authorization: str = Header(...)) -> str:
    token = authorization.removeprefix("Bearer ")
    with db() as con:
        row = con.execute("SELECT token_sha256, revoked FROM devices WHERE id = ?", (x_device_id,)).fetchone()
    # compare_digest even for unknown devices, so timing does not reveal which ids exist
    ok = hmac.compare_digest(row["token_sha256"] if row else "0" * 64, token_hash(token))
    if not row or row["revoked"] or not ok or token == authorization:
        raise HTTPException(401, "bad device credentials")
    return x_device_id


basic = HTTPBasic()


def admin(cred: HTTPBasicCredentials = Depends(basic)) -> None:
    password = os.getenv("FOTA_ADMIN_PASSWORD", "")
    if not password:
        raise HTTPException(503, "dashboard disabled: set FOTA_ADMIN_PASSWORD in .env")
    user_ok = hmac.compare_digest(cred.username.encode(), b"admin")
    pass_ok = hmac.compare_digest(cred.password.encode(), password.encode())
    if not (user_ok and pass_ok):
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Basic"})


Finite = Annotated[float, Field(allow_inf_nan=False)]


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
    proc_us: int = Field(0, ge=0)  # average features + inference time per window


class Event(BaseModel):
    kind: Literal["model_update", "fw_update", "boot"]
    seq: int = Field(ge=0)
    result: Literal["ok", "rejected", "failed", "rolled_back"]
    reason: str = Field("", max_length=48)
    duration_ms: int = Field(0, ge=0)


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/api/v1/telemetry")
def telemetry(t: Telemetry, dev: str = Depends(device)):
    now = time.time()
    with db() as con:
        con.execute("INSERT INTO telemetry (device_id, ts, uptime_s, fw_seq, model_seq, windows, anomalies, "
                    "score_avg, score_max, threshold, rssi, heap, dropped, proc_us) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (dev, now, t.uptime_s, t.fw_seq, t.model_seq, t.windows, t.anomalies, t.score_avg,
                     t.score_max, t.threshold, t.rssi, t.heap, t.dropped, t.proc_us))
        con.execute("UPDATE devices SET last_seen=?, fw_seq=?, model_seq=?, model_version=? WHERE id=?",
                    (now, t.fw_seq, t.model_seq, t.model_version, dev))
    return {"ok": True}


@app.post("/api/v1/events")
def events(e: Event, dev: str = Depends(device)):
    with db() as con:
        con.execute("INSERT INTO events (device_id, ts, kind, seq, result, reason, duration_ms) "
                    "VALUES (?,?,?,?,?,?,?)", (dev, time.time(), e.kind, e.seq, e.result, e.reason, e.duration_ms))
    return {"ok": True}


def published() -> list[dict]:
    """Manifests currently offered to devices (display only; devices verify the signatures themselves)."""
    out = []
    for path in sorted(ARTIFACTS.glob("*/*.txt")):
        fields = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
        out.append({"class": path.parent.name, "type": path.stem, "seq": fields.get("seq", "?"),
                    "version": fields.get("version", "?"), "size": fields.get("size", "?"),
                    "signed": path.with_suffix(".sig").exists()})
    return out


@app.get("/api/v1/devices", dependencies=[Depends(admin)])
def devices_json():
    with db() as con:
        return [dict(r) | {"token_sha256": None} for r in con.execute("SELECT * FROM devices ORDER BY id")]


def sparkline(points: list[tuple[float, float]], width=360, height=60) -> str:
    """score_max over time with the threshold as a dashed line; anomalies above it are red."""
    if not points:
        return '<span class="muted">no data</span>'
    top = max(max(s for s, _ in points), max(t for _, t in points)) * 1.1 or 1
    step = width / max(len(points) - 1, 1)
    y = lambda v: height - v / top * height  # noqa: E731
    line = " ".join(f"{i * step:.1f},{y(s):.1f}" for i, (s, _) in enumerate(points))
    dots = "".join(f'<circle cx="{i * step:.1f}" cy="{y(s):.1f}" r="2" fill="#d33"/>'
                   for i, (s, t) in enumerate(points) if s > t)
    thr = y(points[-1][1])
    return (f'<svg width="{width}" height="{height}" role="img" aria-label="anomaly score">'
            f'<line x1="0" x2="{width}" y1="{thr:.1f}" y2="{thr:.1f}" stroke="#999" stroke-dasharray="4"/>'
            f'<polyline points="{line}" fill="none" stroke="#36c" stroke-width="1.5"/>{dots}</svg>')


def ago(ts) -> str:
    if not ts:
        return "never"
    s = int(time.time() - ts)
    return f"{s}s ago" if s < 120 else f"{s // 60}m ago" if s < 7200 else f"{s // 3600}h ago"


@app.get("/", response_class=HTMLResponse, dependencies=[Depends(admin)])
def dashboard():
    e = html.escape
    with db() as con:
        devs = con.execute("SELECT * FROM devices ORDER BY id").fetchall()
        rows = []
        for d in devs:
            pts = con.execute("SELECT score_max, threshold FROM telemetry WHERE device_id=? "
                              "ORDER BY ts DESC LIMIT 360", (d["id"],)).fetchall()[::-1]
            hour = con.execute("SELECT COALESCE(SUM(anomalies),0), COALESCE(SUM(windows),0), "
                               "COALESCE(SUM(dropped),0), AVG(NULLIF(proc_us,0)) FROM telemetry "
                               "WHERE device_id=? AND ts>?",
                               (d["id"], time.time() - 3600)).fetchone()
            last = con.execute("SELECT rssi, heap FROM telemetry WHERE device_id=? ORDER BY ts DESC LIMIT 1",
                               (d["id"],)).fetchone()
            rows.append(
                f"<tr><td>{e(d['id'])}{' (revoked)' if d['revoked'] else ''}</td><td>{ago(d['last_seen'])}</td>"
                f"<td>{d['fw_seq'] or '-'}</td><td>{d['model_seq'] or '-'} {e(d['model_version'] or '')}</td>"
                f"<td>{hour[0]} / {hour[1]}</td><td>{hour[2]}</td>"
                f"<td>{f'{hour[3] / 1000:.1f} ms' if hour[3] else '-'}</td>"
                f"<td>{last['rssi'] if last else '-'} dBm</td><td>{last['heap'] if last else '-'}</td>"
                f"<td>{sparkline([(p[0], p[1]) for p in pts])}</td></tr>")
        evs = con.execute("SELECT * FROM events ORDER BY ts DESC LIMIT 50").fetchall()
    ev_rows = "".join(
        f"<tr class='{e(v['result'])}'><td>{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(v['ts']))}</td>"
        f"<td>{e(v['device_id'])}</td><td>{e(v['kind'])}</td><td>{v['seq']}</td><td>{e(v['result'])}</td>"
        f"<td>{e(v['reason'] or '')}</td><td>{v['duration_ms'] or ''}</td></tr>" for v in evs)
    pub_rows = "".join(f"<tr><td>{e(p['class'])}</td><td>{e(p['type'])}</td><td>{e(p['seq'])}</td>"
                       f"<td>{e(p['version'])}</td><td>{e(p['size'])}</td>"
                       f"<td>{'yes' if p['signed'] else 'MISSING'}</td></tr>" for p in published())
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="15">
<title>fota dashboard</title><style>
body{{font:14px system-ui,sans-serif;margin:16px;color:#222;background:#fff}}
table{{border-collapse:collapse;margin-bottom:24px;width:100%}}
th,td{{border-bottom:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:middle}}
.muted{{color:#888}} tr.rejected td,tr.failed td,tr.rolled_back td{{color:#b00}} tr.ok td:nth-child(5){{color:#070}}
.scroll{{overflow-x:auto}}
@media (prefers-color-scheme:dark){{body{{background:#111;color:#ddd}} th,td{{border-color:#333}}}}
</style></head><body>
<h1>Devices</h1><div class="scroll"><table><tr><th>id</th><th>last seen</th><th>fw</th><th>model</th>
<th>anomalies/windows (1h)</th><th>dropped (1h)</th><th>proc/window</th><th>rssi</th><th>heap</th><th>score (last 360)</th></tr>
{''.join(rows) or '<tr><td colspan=10 class=muted>no devices: python -m app.admin add &lt;id&gt;</td></tr>'}
</table></div>
<h1>Published</h1><div class="scroll"><table><tr><th>class</th><th>type</th><th>seq</th><th>version</th><th>bytes</th>
<th>signature</th></tr>{pub_rows or '<tr><td colspan=6 class=muted>nothing published</td></tr>'}</table></div>
<h1>Update events</h1><div class="scroll"><table><tr><th>time</th><th>device</th><th>kind</th><th>seq</th>
<th>result</th><th>reason</th><th>ms</th></tr>{ev_rows or '<tr><td colspan=7 class=muted>none yet</td></tr>'}
</table></div></body></html>"""
