import base64
import importlib
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(ROOT / "tools"), str(ROOT / "ml")]

TELEMETRY = {"uptime_s": 10, "fw_seq": 1, "model_seq": 2, "model_version": "ae-v2", "windows": 60,
             "anomalies": 3, "score_avg": 0.4, "score_max": 2.5, "threshold": 1.2, "rssi": -60, "heap": 150000,
             "dropped": 0, "proc_us": 5300, "calibrated": True, "faults": {"imbalance": 2, "unknown": 1}}


class Dev:
    """A device: its own P-256 key and counter, signing like components/core/reqsig.c."""

    def __init__(self, client, dev_id):
        self.client, self.id, self.counter = client, dev_id, 0
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pem = self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def headers(self, method, path, body=b"", counter=None):
        from app.reqsig import canonical
        self.counter = counter if counter is not None else self.counter + 1
        sig = self.key.sign(canonical(method, path, self.counter, body), ec.ECDSA(hashes.SHA256()))
        return {"X-Device-Id": self.id, "X-Counter": str(self.counter), "X-Signature": base64.b64encode(sig).decode()}

    def post(self, path, payload, **kw):
        body = json.dumps(payload).encode()
        return self.client.post(path, content=body, headers=self.headers("POST", path, body, **kw)
                                | {"Content-Type": "application/json"})

    def get(self, path):
        return self.client.get(path, headers=self.headers("GET", path))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FOTA_DB", str(tmp_path / "fota.db"))
    monkeypatch.setenv("FOTA_ARTIFACTS", str(tmp_path / "artifacts"))
    monkeypatch.setenv("FOTA_ADMIN_PASSWORD", "s3cret")
    import app.main
    main = importlib.reload(app.main)
    client = TestClient(main.app)
    d = Dev(client, "dev01")
    main.enroll("dev01", d.pem, grp="lab")
    return client, d, main, tmp_path / "artifacts"


def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


def test_signed_requests_and_replay(env):
    client, d, main, _ = env
    assert d.post("/api/v1/telemetry", TELEMETRY).status_code == 200
    assert d.post("/api/v1/telemetry", TELEMETRY, counter=d.counter).status_code == 401  # same counter again
    assert d.post("/api/v1/telemetry", TELEMETRY, counter=1).status_code == 401          # older counter
    body = json.dumps(TELEMETRY).encode()
    h = d.headers("POST", "/api/v1/telemetry", body)
    tampered = body.replace(b'"anomalies": 3', b'"anomalies": 0')
    assert client.post("/api/v1/telemetry", content=tampered, headers=h).status_code == 401
    h = d.headers("POST", "/api/v1/events", body)  # signed for another path
    assert client.post("/api/v1/telemetry", content=body, headers=h | {"Content-Type": "application/json"}).status_code == 401
    stranger = Dev(client, "dev01")  # right id, wrong key
    assert stranger.post("/api/v1/telemetry", TELEMETRY, counter=999).status_code == 401
    assert client.post("/api/v1/telemetry", json=TELEMETRY).status_code == 401
    with main.db() as con:
        con.execute("UPDATE devices SET revoked=1")
    assert d.post("/api/v1/telemetry", TELEMETRY).status_code == 401


def test_payload_validation(env):
    client, d, _, _ = env
    assert d.post("/api/v1/telemetry", TELEMETRY | {"rssi": 5}).status_code == 422
    assert d.post("/api/v1/telemetry", TELEMETRY | {"faults": {"<script>": 1}}).status_code == 422
    assert d.post("/api/v1/telemetry", TELEMETRY | {"faults": {f"c{i}": 1 for i in range(20)}}).status_code == 422
    body = json.dumps(TELEMETRY).replace('"score_avg": 0.4', '"score_avg": NaN').encode()
    h = d.headers("POST", "/api/v1/telemetry", body) | {"Content-Type": "application/json"}
    assert client.post("/api/v1/telemetry", content=body, headers=h).status_code == 422
    assert d.post("/api/v1/events", {"kind": "x", "seq": 1, "result": "ok"}).status_code == 422
    assert d.post("/api/v1/events", {"kind": "drift", "seq": 2, "result": "ok", "reason": "rising"}).status_code == 200


def write_cose(base: Path, rel: str, seq: int, kind=2):
    import cbor2
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(cbor2.dumps(cbor2.CBORTag(18, [b"\xa1\x01\x26", {}, cbor2.dumps({2: kind, 4: seq, 5: f"v{seq}"}),
                                                 bytes(64)])))
    return p


def test_update_channels_and_rollouts(env):
    client, d, main, art = env
    assert d.get("/api/v1/update/model").status_code == 204  # nothing published
    stable = write_cose(art, "vibe-s3/model.cose", 1)
    r = d.get("/api/v1/update/model")
    assert r.status_code == 200 and r.content == stable.read_bytes() and r.headers["content-type"] == "application/cose"
    assert d.get("/api/v1/update/bootloader").status_code == 422

    # 20 devices, a 30 % rollout of seq 2: deterministic subset, the rest keeps getting the stable seq 1
    write_cose(art, "vibe-s3/candidates/model-2.cose", 2)
    from app.admin import main as admin
    admin(["rollout", "start", "model", "vibe-s3/candidates/model-2.cose", "--percent", "30", "--halt-at", "0.5",
           "--min", "2"])
    devs = [Dev(client, f"d{i:02d}") for i in range(20)]
    for x in devs:
        main.enroll(x.id, x.pem)
    got = {x.id: x.get("/api/v1/update/model").content for x in devs}
    picked = [i for i, x in enumerate(devs) if b"v2" in got[x.id]]
    assert 2 <= len(picked) <= 12, picked
    assert all(b"v2" in devs[i].get("/api/v1/update/model").content for i in picked)  # stable selection

    # failures among the picked devices halt it automatically; everyone is back on stable
    for i in picked[:2]:
        assert devs[i].post("/api/v1/events", {"kind": "model_update", "seq": 2, "result": "rejected",
                                               "reason": "selftest"}).status_code == 200
    rollouts = client.get("/api/v1/rollouts", headers=basic("admin", "s3cret")).json()
    assert rollouts[0]["status"] == "halted" and rollouts[0]["failed"] == 2 and "auto-halted" in rollouts[0]["note"]
    assert all(b"v1" in devs[i].get("/api/v1/update/model").content for i in picked)

    # a group-scoped rollout that succeeds, widened and promoted to stable
    write_cose(art, "vibe-s3/candidates/model-3.cose", 3)
    admin(["rollout", "start", "model", "vibe-s3/candidates/model-3.cose", "--percent", "100", "--group", "lab"])
    assert b"v3" in d.get("/api/v1/update/model").content       # dev01 is in "lab"
    assert b"v1" in devs[0].get("/api/v1/update/model").content  # others are not
    rid = client.get("/api/v1/rollouts", headers=basic("admin", "s3cret")).json()[0]["id"]
    admin(["rollout", "promote", str(rid)])
    assert b"v3" in devs[0].get("/api/v1/update/model").content  # promoted: stable for everyone
    write_cose(art, "vibe-s3/model.cose", 4)                       # a newer stable release still wins
    assert b"v4" in devs[0].get("/api/v1/update/model").content


def test_admin_refuses_paths_outside_candidates(env, capsys):
    _, _, _, art = env
    from app.admin import main as admin
    write_cose(art, "vibe-s3/model.cose", 1)
    for bad in ("vibe-s3/model.cose", "../../etc/passwd", "vibe-s3/candidates/missing.cose"):
        with pytest.raises(SystemExit):
            admin(["rollout", "start", "model", bad])
    write_cose(art, "vibe-s3/candidates/fw-2.cose", 2, kind=1)
    with pytest.raises(SystemExit):
        admin(["rollout", "start", "model", "vibe-s3/candidates/fw-2.cose"])  # type mismatch


def test_dashboard(env):
    client, d, _, art = env
    write_cose(art, "vibe-s3/model.cose", 1)
    d.post("/api/v1/telemetry", TELEMETRY)
    d.post("/api/v1/events", {"kind": "boot", "seq": 1, "result": "ok", "reason": "<script>x</script>"})
    d.post("/api/v1/events", {"kind": "drift", "seq": 2, "result": "ok", "reason": "rising"})
    assert client.get("/").status_code == 401
    r = client.get("/", headers=basic("admin", "s3cret"))
    assert r.status_code == 200
    for text in ("dev01", "ae-v2", "<polyline", "5.3 ms", "imbalance 2", "unknown 1", "drift", "<b>cal</b>",
                 "vibe-s3/model.cose"):
        assert text in r.text, text
    assert "<script>x" not in r.text and "&lt;script&gt;" in r.text
    devs = client.get("/api/v1/devices", headers=basic("admin", "s3cret")).json()
    assert "pubkey" not in devs[0] and len(devs[0]["fingerprint"]) == 16
