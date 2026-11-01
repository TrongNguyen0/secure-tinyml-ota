import base64
import importlib
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

TELEMETRY = {"uptime_s": 10, "fw_seq": 1, "model_seq": 2, "model_version": "ae-v2", "windows": 60,
             "anomalies": 3, "score_avg": 0.4, "score_max": 2.5, "threshold": 1.2, "rssi": -60, "heap": 150000,
             "dropped": 0, "proc_us": 5300}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FOTA_DB", str(tmp_path / "fota.db"))
    monkeypatch.setenv("FOTA_ARTIFACTS", str(tmp_path / "artifacts"))
    monkeypatch.setenv("FOTA_ADMIN_PASSWORD", "s3cret")
    (tmp_path / "artifacts/vibe-s3").mkdir(parents=True)
    (tmp_path / "artifacts/vibe-s3/model.txt").write_text("format=1\ntype=model\nseq=2\nversion=ae-v2\nsize=10\n")
    import app.main
    main = importlib.reload(app.main)
    token = main.add_device("dev01")
    return TestClient(main.app), token, main


def dev_headers(token, device="dev01"):
    return {"X-Device-Id": device, "Authorization": f"Bearer {token}"}


def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


def test_telemetry_and_events_need_valid_token(env):
    client, token, _ = env
    assert client.post("/api/v1/telemetry", json=TELEMETRY, headers=dev_headers(token)).status_code == 200
    assert client.post("/api/v1/telemetry", json=TELEMETRY, headers=dev_headers("wrong")).status_code == 401
    assert client.post("/api/v1/telemetry", json=TELEMETRY, headers=dev_headers(token, "dev02")).status_code == 401
    raw = {"X-Device-Id": "dev01", "Authorization": token}  # missing "Bearer "
    assert client.post("/api/v1/telemetry", json=TELEMETRY, headers=raw).status_code == 401
    ev = {"kind": "model_update", "seq": 2, "result": "rejected", "reason": "bad_signature"}
    assert client.post("/api/v1/events", json=ev, headers=dev_headers(token)).status_code == 200


def test_rejects_bad_payloads(env):
    client, token, _ = env
    h = dev_headers(token)
    assert client.post("/api/v1/telemetry", json=TELEMETRY | {"rssi": 5}, headers=h).status_code == 422
    assert client.post("/api/v1/telemetry", json=TELEMETRY | {"windows": -1}, headers=h).status_code == 422
    bad_nan = '{"uptime_s":1,"fw_seq":1,"model_seq":1,"windows":1,"anomalies":0,"score_avg":NaN,' \
              '"score_max":1,"threshold":1,"rssi":-50,"heap":1,"dropped":0}'
    r = client.post("/api/v1/telemetry", content=bad_nan, headers=h | {"Content-Type": "application/json"})
    assert r.status_code == 422
    assert client.post("/api/v1/events", json={"kind": "x", "seq": 1, "result": "ok"}, headers=h).status_code == 422
    bad_id = {"X-Device-Id": "../etc", "Authorization": f"Bearer {token}"}
    assert client.post("/api/v1/telemetry", json=TELEMETRY, headers=bad_id).status_code == 422


def test_revoked_device_is_locked_out(env):
    client, token, main = env
    with main.db() as con:
        con.execute("UPDATE devices SET revoked=1 WHERE id='dev01'")
    assert client.post("/api/v1/telemetry", json=TELEMETRY, headers=dev_headers(token)).status_code == 401


def test_dashboard_requires_admin_and_escapes(env):
    client, token, main = env
    client.post("/api/v1/telemetry", json=TELEMETRY, headers=dev_headers(token))
    client.post("/api/v1/events", json={"kind": "boot", "seq": 1, "result": "ok", "reason": "<script>x</script>"},
                headers=dev_headers(token))
    assert client.get("/").status_code == 401
    assert client.get("/", headers=basic("admin", "nope")).status_code == 401
    r = client.get("/", headers=basic("admin", "s3cret"))
    assert r.status_code == 200
    assert "dev01" in r.text and "ae-v2" in r.text and "<polyline" in r.text and "5.3 ms" in r.text
    assert "<script>x" not in r.text and "&lt;script&gt;" in r.text
    devs = client.get("/api/v1/devices", headers=basic("admin", "s3cret")).json()
    assert devs[0]["id"] == "dev01" and devs[0]["token_sha256"] is None and devs[0]["model_seq"] == 2


def test_dashboard_disabled_without_password(env, monkeypatch):
    client, _, _ = env
    monkeypatch.setenv("FOTA_ADMIN_PASSWORD", "")
    assert client.get("/", headers=basic("admin", "")).status_code == 503
