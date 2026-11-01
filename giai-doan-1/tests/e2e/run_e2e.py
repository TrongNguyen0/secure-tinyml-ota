"""End-to-end test: real pi-server Caddy + real fota container in Docker, a simulated device, real release tooling.

    python tests/e2e/run_e2e.py [--pi-server ../pi-server]

No tunnel is started: Caddy is published on 127.0.0.1:18080 only. Uses a throw-away signing key, never keys/.
Scenarios follow docs/DESIGN.md section 7 ("Chặn gói không hợp lệ").
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools")]
from device_sim import SimDevice  # noqa: E402
from keygen import write_pair  # noqa: E402
from package import pack, unpack  # noqa: E402
from release import release  # noqa: E402

BASE = "http://127.0.0.1:18080/fota"
ENV = os.environ | {"MSYS_NO_PATHCONV": "1"}
if hasattr(os, "getuid"):  # Linux/macOS: the fota container must own ./data, which this script creates
    ENV["FOTA_UID"] = str(os.getuid())
results = []


def sh(*cmd, cwd=None, capture=False):
    r = subprocess.run(cmd, cwd=cwd, env=ENV, check=True, text=True, capture_output=capture)
    return r.stdout if capture else None


def expect(name, got, want):
    ok = got == want
    results.append((ok, name, got, want))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {got}" + ("" if ok else f" (expected {want})"))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    near = [d / "pi-server" for d in (ROOT.parent, ROOT.parent.parent) if (d / "pi-server").exists()]
    ap.add_argument("--pi-server", type=Path, default=near[0] if near else ROOT / "missing-pi-server",
                    help="local pi-server checkout (default: next to this repo, else cloned from GitHub)")
    ap.add_argument("--keep", action="store_true", help="leave containers running for manual inspection")
    a = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="sto-e2e-"))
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

    priv, pub = tmp / "keys/priv.pem", tmp / "keys/pub.pem"
    write_pair(priv, pub)
    other_priv, other_pub = tmp / "keys/other.pem", tmp / "keys/other_pub.pem"
    write_pair(other_priv, other_pub)
    artifacts = fota / "artifacts"
    model_pkg = (ROOT / "ml/out/model.pkg").read_bytes()
    fw_bin = ROOT / "firmware/esp32s3/build/secure_tinyml_ota.bin"

    try:
        sh(*core, "up", "-d", "caddy", cwd=pi)
        sh(*app, "up", "-d", "--build", cwd=pi)
        sh(*core, "exec", "-T", "caddy", "caddy", "reload", "--config", "/etc/caddy/Caddyfile", cwd=pi)
        out = sh(*app, "exec", "-T", "fota", "python", "-m", "app.admin", "add", "sim01", cwd=pi, capture=True)
        token = re.search(r": (\S+)$", out.strip()).group(1)
        dev = SimDevice(BASE, "sim01", token, pub.read_bytes(), fw_seq=0)
        http = httpx.Client(timeout=10)

        # Routing and access control through the real Caddy.
        expect("health via Caddy", http.get(f"{BASE}/healthz").status_code, 200)
        expect("unknown project -> 404", http.get("http://127.0.0.1:18080/nope").status_code, 404)
        expect("dashboard needs password", http.get(f"{BASE}/").status_code, 401)
        expect("telemetry with wrong token", httpx.post(f"{BASE}/api/v1/telemetry", json={},
               headers={"X-Device-Id": "sim01", "Authorization": "Bearer x"}).status_code, 401)
        expect("nothing published yet", dev.check_model(), ("none", "absent"))

        # 1. Firmware first: the real image built by ESP-IDF (version.txt = 1); the device left the factory at 0.
        if fw_bin.exists():
            release("firmware", fw_bin.read_bytes(), 1, "0.1.0", "vibe-s3", priv.read_bytes(), artifacts)
            expect("firmware seq1 installs", dev.check_firmware(), ("ok", ""))
            expect("firmware not reinstalled", dev.check_firmware(), ("none", "not_newer"))
        else:
            print("[SKIP] firmware: build it first (firmware/esp32s3/build/secure_tinyml_ota.bin)")
            dev.fw_seq = 1

        # 2. Valid model.
        release("model", model_pkg, 1, "ae-v1", "vibe-s3", priv.read_bytes(), artifacts)
        expect("model seq1 installs", dev.check_model(), ("ok", ""))
        r = http.get(f"{BASE}/artifacts/vibe-s3/model.txt")
        expect("manifest not cacheable", r.headers.get("cache-control"), "no-store")
        expect("same seq again", dev.check_model(), ("none", "not_newer"))

        # 3. Signed by an unknown key (attacker controls the server).
        release("model", model_pkg, 2, "evil", "vibe-s3", other_priv.read_bytes(), artifacts)
        expect("foreign signature", dev.check_model(), ("rejected", "bad_signature"))

        # 4. Manifest edited after signing.
        release("model", model_pkg, 2, "ae-v2", "vibe-s3", priv.read_bytes(), artifacts)
        m = artifacts / "vibe-s3/model.txt"
        m.write_text(m.read_text().replace("seq=2", "seq=3"))
        expect("edited manifest", dev.check_model(), ("rejected", "bad_signature"))

        # 5. Blob swapped on the server (manifest + signature intact).
        release("model", model_pkg, 2, "ae-v2", "vibe-s3", priv.read_bytes(), artifacts)
        sha = re.search(r"sha256=(\w+)", m.read_text()).group(1)
        blob = artifacts / f"blobs/{sha}.bin"
        original = blob.read_bytes()
        blob.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        expect("swapped blob", dev.check_model(), ("rejected", "hash_mismatch"))
        blob.write_bytes(original)

        # 6. Downgrade: an old, correctly signed manifest is replayed.
        expect("seq2 installs", dev.check_model(), ("ok", ""))
        release("model", model_pkg, 1, "ae-v1", "vibe-s3", priv.read_bytes(), artifacts)
        expect("replayed seq1", dev.check_model(), ("none", "not_newer"))

        # 7. Correctly signed but broken model: golden scores do not match.
        p = unpack(model_pkg)
        p.golden_score = (p.golden_score * 1.5).astype("float32")
        release("model", pack(p), 3, "broken", "vibe-s3", priv.read_bytes(), artifacts)
        expect("broken model", dev.check_model(), ("rejected", "selftest"))
        expect("still running seq2", dev.model_seq, 2)

        # 8. Model needing a newer firmware.
        release("model", model_pkg, 4, "needs-fw9", "vibe-s3", priv.read_bytes(), artifacts, min_fw_seq=9)
        expect("needs newer firmware", dev.check_model(), ("rejected", "needs_newer_firmware"))

        # Telemetry + dashboard.
        expect("telemetry accepted", dev.telemetry(anomalies=2, score_max=3.2), 200)
        page = http.get(f"{BASE}/", auth=("admin", "e2e-admin")).text
        expect("dashboard shows device", "sim01" in page and "ae-v2" in page, True)
        expect("dashboard shows rejections", page.count("rejected") >= 4, True)
        expect("dashboard lists published", "needs-fw9" in page, True)
    finally:
        if not a.keep:
            subprocess.run([*app, "down", "-v", "--rmi", "local"], cwd=pi, env=ENV, capture_output=True)
            subprocess.run([*core, "down", "-v"], cwd=pi, env=ENV, capture_output=True)
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print(f"left running; files in {tmp}")

    failed = [r for r in results if not r[0]]
    print(f"\n{len(results) - len(failed)}/{len(results)} end-to-end checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
