"""End-to-end test (phase 2): real pi-server Caddy + real fota container in Docker, simulated devices with their own
keys, real release tooling (COSE manifests, delta patches, candidates), staged rollouts.

    python tests/e2e/run_e2e.py [--pi-server ../pi-server] [--keep]

No tunnel is started: Caddy is published on 127.0.0.1:18080 only. Uses throw-away signing keys, never keys/.
"""
import argparse
import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import cbor2
import httpx
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools"), str(ROOT / "server/fota")]
from device_sim import SimDevice  # noqa: E402
from keygen import write_pair  # noqa: E402
from package import pack, unpack  # noqa: E402
from release import release  # noqa: E402

BASE = "http://127.0.0.1:18080/fota"
ENV = os.environ | {"MSYS_NO_PATHCONV": "1"}
if hasattr(os, "getuid"):  # Linux/macOS: the fota container must own ./data, which this script creates
    ENV["FOTA_UID"] = str(os.getuid())
results = []


def sh(*cmd, cwd=None, capture=False, stdin=None):
    r = subprocess.run(cmd, cwd=cwd, env=ENV, check=True, text=True, capture_output=capture, input=stdin)
    return r.stdout if capture else None


def expect(name, got, want):
    ok = got == want
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {got}" + ("" if ok else f" (expected {want})"))


def main():
    near = [d / "pi-server" for d in (ROOT.parent, ROOT.parent.parent) if (d / "pi-server").exists()]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pi-server", type=Path, default=near[0] if near else ROOT / "missing-pi-server")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="sto2-e2e-"))
    pi = tmp / "pi-server"
    if a.pi_server.exists():
        shutil.copytree(a.pi_server, pi, ignore=shutil.ignore_patterns(".git", "projects"))
    else:
        sh("git", "clone", "--depth", "1", "https://github.com/TrongNguyen0/pi-server", str(pi))
    (pi / "projects").mkdir(exist_ok=True)
    fota = pi / "projects/fota"
    shutil.copytree(ROOT / "server/fota", fota, ignore=shutil.ignore_patterns("data", "tests", ".env", "__pycache__"))
    (fota / "data").mkdir(exist_ok=True)
    (fota / ".env").write_text("FOTA_ADMIN_PASSWORD=e2e-admin\n")
    (pi / "e2e.override.yml").write_text('services:\n  caddy:\n    ports: ["127.0.0.1:18080:8080"]\n')
    core = ["docker", "compose", "-f", "compose.yml", "-f", "e2e.override.yml"]
    app = ["docker", "compose", "-f", "projects/fota/compose.yml"]
    admin = [*app, "exec", "-T", "fota", "python", "-m", "app.admin"]

    write_pair(tmp / "keys/priv.pem", tmp / "keys/pub.pem")
    write_pair(tmp / "keys/evil.pem", tmp / "keys/evil_pub.pem")
    priv, evil, pub = (tmp / "keys/priv.pem").read_bytes(), (tmp / "keys/evil.pem").read_bytes(), (tmp / "keys/pub.pem")
    art = fota / "artifacts"
    pkg1 = (ROOT / "ml/out/model.pkg").read_bytes()
    p2 = unpack(pkg1)
    p2.threshold *= 1.05  # a "retrained" model: small change, good delta candidate
    pkg2 = pack(p2)
    fw_bin = ROOT / "firmware/esp32s3/build/secure_tinyml_ota.bin"
    fw_secure = ROOT / "firmware/esp32s3/build-secure/secure_tinyml_ota.bin"

    def device(dev_id, group="default", **kw):
        d = SimDevice(BASE, dev_id, pub.read_bytes(), **kw)
        sh(*admin, "enroll", dev_id, "--group", group, cwd=pi, stdin=d.pubkey_pem)
        return d

    try:
        sh(*core, "up", "-d", "caddy", cwd=pi)
        sh(*app, "up", "-d", "--build", cwd=pi)
        sh(*core, "exec", "-T", "caddy", "caddy", "reload", "--config", "/etc/caddy/Caddyfile", cwd=pi)
        http = httpx.Client(timeout=10)
        dev = device("sim01", fw_seq=0)

        # Signed requests through the real Caddy.
        expect("health", http.get(f"{BASE}/healthz").status_code, 200)
        expect("unsigned request", http.get(f"{BASE}/api/v1/update/model").status_code, 401)
        r = dev.api("GET", "/api/v1/update/model")
        expect("signed request, nothing published", r.status_code, 204)
        replay = {k: r.request.headers[k] for k in ("X-Device-Id", "X-Counter", "X-Signature")}
        expect("replayed request", http.get(f"{BASE}/api/v1/update/model", headers=replay).status_code, 401)

        # 1. Firmware: the real ESP-IDF image (version.txt = 1).
        if fw_bin.exists():
            release("firmware", fw_bin.read_bytes(), 1, "0.1.0", "vibe-s3", priv, art)
            expect("firmware seq1", dev.check_firmware(), ("ok", ""))
        else:
            dev.fw_seq = 1

        # 2. Model seq1, then seq2 published with a delta patch from seq1.
        release("model", pkg1, 1, "ae-v1", "vibe-s3", priv, art)
        expect("model seq1", dev.check_model(), ("ok", ""))
        release("model", pkg2, 2, "ae-v2", "vibe-s3", priv, art, delta_from=pkg1)
        state, m = dev.manifest("model")
        patch = http.get(f"{BASE}/artifacts/blobs/{m[11][4].hex()}.bin").content if m and 11 in m else b""
        expect("delta offered and served", (11 in m, len(patch) == m[11][3],
                                            hashlib.sha256(patch).digest() == m[11][4]), (True, True, True))
        print(f"       delta: {len(patch)} bytes instead of {m[6]} ({len(patch) / m[6]:.1%})")
        expect("model seq2 (full path in the simulator)", dev.check_model(), ("ok", ""))

        # 3. Attacks on the stable channel.
        release("model", pkg2, 3, "evil", "vibe-s3", evil, art)
        expect("foreign signature", dev.check_model(), ("rejected", "bad_signature"))
        release("model", pkg2, 3, "ae-v3", "vibe-s3", priv, art)
        cose = art / "vibe-s3/model.cose"
        buf = bytearray(cose.read_bytes())
        buf[buf.index(b"ae-v3")] ^= 1
        cose.write_bytes(bytes(buf))
        expect("manifest edited after signing", dev.check_model(), ("rejected", "bad_signature"))
        release("model", pkg2, 3, "ae-v3", "vibe-s3", priv, art)
        blob = art / f"blobs/{hashlib.sha256(pkg2).hexdigest()}.bin"
        good = blob.read_bytes()
        blob.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
        expect("blob swapped on the server", dev.check_model(), ("rejected", "hash_mismatch"))
        blob.write_bytes(good)
        release("model", pkg1, 1, "ae-v1", "vibe-s3", priv, art)
        expect("old manifest replayed", dev.check_model(), ("none", "not_newer"))
        bad = unpack(pkg2)
        bad.golden_score = (bad.golden_score * 1.5).astype("float32")
        release("model", pack(bad), 3, "broken", "vibe-s3", priv, art)
        expect("signed but broken model", dev.check_model(), ("rejected", "selftest"))
        expect("still on seq2", dev.model_seq, 2)
        if fw_secure.exists():  # image built with CONFIG_BOOTLOADER_APP_SECURE_VERSION=1
            low = device("sim-efuse", fw_seq=0, secure_version=2)
            release("firmware", fw_secure.read_bytes(), 1, "sec-1", "vibe-s3", priv, art)
            expect("secure_version below eFuse counter", low.check_firmware(), ("rejected", "secure_version_too_low"))

        # 4. Staged rollout: a broken candidate reaches a few devices and halts itself.
        release("model", pkg2, 2, "ae-v2", "vibe-s3", priv, art)  # stable back to seq2
        fleet = [device(f"fleet{i}") for i in range(8)]
        for d in fleet:
            d.check_model()
        release("model", pack(bad), 4, "canary-bad", "vibe-s3", priv, art, candidate=True)
        sh(*admin, "rollout", "start", "model", "vibe-s3/candidates/model-4.cose", "--percent", "50", "--halt-at",
           "0.5", "--min", "2", cwd=pi)
        outcomes = [d.check_model() for d in fleet]
        hit = sum(1 for o in outcomes if o == ("rejected", "selftest"))
        print(f"       canary reached {hit}/8 devices")
        rollouts = http.get(f"{BASE}/api/v1/rollouts", auth=("admin", "e2e-admin")).json()
        expect("bad canary auto-halted", rollouts[0]["status"] == "halted" if hit >= 2 else "too few picked", True)
        expect("fleet still on seq2", {d.model_seq for d in fleet}, {2})

        # 5. A good candidate for one group, then promoted to everyone.
        lab = [device(f"lab{i}", group="lab") for i in range(2)]
        for d in lab:
            d.check_model()
        release("model", pkg1, 5, "ae-v5", "vibe-s3", priv, art, candidate=True)
        sh(*admin, "rollout", "start", "model", "vibe-s3/candidates/model-5.cose", "--percent", "100", "--group", "lab",
           cwd=pi)
        expect("lab group gets seq5", [d.check_model() for d in lab], [("ok", "")] * 2)
        expect("others do not", fleet[0].check_model(), ("none", "not_newer"))
        rid = http.get(f"{BASE}/api/v1/rollouts", auth=("admin", "e2e-admin")).json()[0]["id"]
        sh(*admin, "rollout", "promote", str(rid), cwd=pi)
        expect("after promote everyone gets seq5", {d.check_model()[0] for d in fleet}, {"ok"})

        # 6. STM32 node channel: the real MCUboot image signed by imgtool, offered to the gateway device.
        node_bin = ROOT / "firmware/stm32-node/build/stm32-node/zephyr/zephyr.signed.bin"
        if node_bin.exists():
            release("node", node_bin.read_bytes(), 1, "node-1", "stm32-l476", priv, art)
            state, m = dev.manifest("node")
            expect("node manifest for the gateway", (state, m[2], m[3], m[6] == node_bin.stat().st_size),
                   ("ok", 3, "stm32-l476", True))

        # Telemetry with fault types, dashboard.
        expect("telemetry", dev.telemetry(anomalies=3, score_max=3.2,
                                          faults={"imbalance": 2, "loose": 0, "unknown": 1}), 200)
        page = http.get(f"{BASE}/", auth=("admin", "e2e-admin")).text
        for text in ("sim01", "imbalance 2", "halted", "auto-halted", "candidates/model-5.cose", "fleet7"):
            expect(f"dashboard shows {text!r}", text in page, True)
    finally:
        if not all(results):  # diagnostics before the containers disappear: requests that did not return 200
            logs = subprocess.run([*app, "logs", "--no-log-prefix", "fota"], cwd=pi, env=ENV, capture_output=True,
                                  text=True).stdout
            for line in logs.splitlines():
                if '"status"' in line and '"status": 200' not in line:
                    print(line)
        if not a.keep:
            subprocess.run([*app, "down", "-v", "--rmi", "local"], cwd=pi, env=ENV, capture_output=True)
            subprocess.run([*core, "down", "-v"], cwd=pi, env=ENV, capture_output=True)
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print(f"left running; files in {tmp}")
    print(f"\n{sum(results)}/{len(results)} end-to-end checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
