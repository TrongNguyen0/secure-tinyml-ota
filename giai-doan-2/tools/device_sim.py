"""Simulated device (phase 2): its own P-256 identity, signed requests, COSE manifests chosen by the server's
rollouts, full-image installs with the golden self-test. Mirrors firmware/esp32s3/main/{updater,install}.c; the C
logic itself (including delta patches) is tested in firmware/esp32s3/test/host.

    python tools/device_sim.py --base https://example.com/fota --id sim01 --enroll-pem sim01.pem   (print key)
    python tools/device_sim.py --base https://example.com/fota --id sim01 --key sim01.key
"""
import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

import cbor2
import httpx
import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools"), str(ROOT / "server/fota")]
import features  # noqa: E402
from app.reqsig import canonical  # noqa: E402
from cose import verify1  # noqa: E402
from package import unpack  # noqa: E402
from release import app_desc  # noqa: E402

SLOT_SIZE = {"model": 0x100000, "firmware": 0x300000}  # partitions.csv
TYPE = {"firmware": 1, "model": 2, "node": 3}
MF_ERR = {"sig": "bad_signature", "format": "bad_format"}


class SimDevice:
    def __init__(self, base, dev_id, update_pub_pem: bytes, key=None, dev_class="vibe-s3", fw_seq=1, secure_version=0):
        self.base, self.id, self.dev_class, self.fw_seq = base.rstrip("/"), dev_id, dev_class, fw_seq
        self.secure_version = secure_version
        self.update_pub = serialization.load_pem_public_key(update_pub_pem)
        self.key = key or ec.generate_private_key(ec.SECP256R1())
        self.counter = 0
        self.http = httpx.Client(timeout=15)
        self.model_seq, self.model_version, self.package = 0, "", None

    @property
    def pubkey_pem(self) -> str:
        return self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def api(self, method, path, payload=None) -> httpx.Response:
        body = json.dumps(payload).encode() if payload is not None else b""
        self.counter += 1
        sig = self.key.sign(canonical(method, path, self.counter, body), ec.ECDSA(hashes.SHA256()))
        headers = {"X-Device-Id": self.id, "X-Counter": str(self.counter), "X-Signature": base64.b64encode(sig).decode()}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        return self.http.request(method, self.base + path, content=body or None, headers=headers)

    def _event(self, kind, seq, result, reason="", ms=0):
        return self.api("POST", "/api/v1/events", {"kind": kind, "seq": seq, "result": result, "reason": reason,
                                                    "duration_ms": ms}).status_code

    def manifest(self, kind):
        """('absent'|'bad_signature'|'bad_format'|'ok', manifest dict)"""
        r = self.api("GET", f"/api/v1/update/{kind}")
        if r.status_code in (204, 404):
            return "absent", None
        r.raise_for_status()
        if len(r.content) > 1024:
            return "bad_format", None
        try:
            payload = verify1(r.content, self.update_pub)  # signature first, parse after
            m = cbor2.loads(payload)
        except InvalidSignature:
            return "bad_signature", None
        except Exception:  # noqa: BLE001 - anything malformed
            return "bad_format", None
        if not isinstance(m, dict) or m.get(1) != 2 or not {2, 3, 4, 5, 6, 7} <= m.keys():
            return "bad_format", None
        return "ok", m

    def _policy(self, m, kind, installed):
        if m[2] != TYPE[kind]:
            return "wrong_type"
        if m[3] != self.dev_class:
            return "wrong_class"
        if m[4] <= installed:
            return "not_newer"
        if m[6] > SLOT_SIZE[kind]:
            return "too_large"
        if kind == "firmware" and m.get(12, 0) < self.secure_version:
            return "secure_version_too_low"
        if kind == "model" and m.get(8, 0) > self.fw_seq:
            return "needs_newer_firmware"
        if kind == "model" and m.get(9) != features.VERSION:
            return "feature_mismatch"
        return None

    def _download(self, m):
        blob = self.http.get(f"{self.base}/artifacts/blobs/{m[7].hex()}.bin").content
        return blob if len(blob) == m[6] and hashlib.sha256(blob).digest() == m[7] else None

    def _check(self, kind, installed):
        event = "model_update" if kind == "model" else "fw_update"
        state, m = self.manifest(kind)
        if state == "absent":
            return "none", "absent", None, None
        if state != "ok":
            self._event(event, 0, "rejected", state)
            return "rejected", state, None, None
        reason = self._policy(m, kind, installed)
        if reason == "not_newer":
            return "none", reason, m, None
        if reason:
            self._event(event, m[4], "rejected", reason)
            return "rejected", reason, m, None
        blob = self._download(m)
        if blob is None:
            self._event(event, m[4], "rejected", "hash_mismatch")
            return "rejected", "hash_mismatch", m, None
        return None, None, m, blob

    def check_model(self):
        result, reason, m, blob = self._check("model", self.model_seq)
        if result:
            return result, reason
        try:
            pkg = unpack(blob)
        except Exception:  # noqa: BLE001
            self._event("model_update", m[4], "rejected", "bad_package")
            return "rejected", "bad_package"
        err, classes_ok = self.selftest(pkg)
        if not (err <= m[10] / 1e6 and classes_ok):
            self._event("model_update", m[4], "rejected", f"selftest err={err:.4f}")
            return "rejected", "selftest"
        self.model_seq, self.model_version, self.package = m[4], m[5], pkg
        self._event("model_update", m[4], "ok", f"full selftest_err={err:.4f}")
        return "ok", ""

    @staticmethod
    def selftest(pkg):
        from train import int8_outputs, int8_scores  # TensorFlow, only needed here
        x = ((pkg.golden_x - pkg.mean) / pkg.std).astype(np.float32)
        s = int8_scores(pkg.model, x)
        err = float(np.max(np.abs(s - pkg.golden_score) / np.maximum(np.abs(pkg.golden_score), 1.0)))
        ok = not pkg.labels or bool((int8_outputs(pkg.classifier, x).argmax(axis=1) == pkg.golden_class).all())
        return err, ok

    def check_firmware(self):
        result, reason, m, blob = self._check("firmware", self.fw_seq)
        if result:
            return result, reason
        try:  # "reboot": the new image's version.txt becomes the firmware seq; mismatch = rolled back
            booted = int(app_desc(blob)[0])
        except ValueError:
            booted = None
        if booted != m[4]:
            self._event("fw_update", m[4], "rolled_back", "boot_failed_or_selfcheck")
            return "rolled_back", "image"
        self.fw_seq = m[4]
        self._event("fw_update", m[4], "ok", "full")
        return "ok", ""

    def telemetry(self, windows=60, anomalies=0, score_avg=0.3, score_max=0.8, faults=None):
        labels = self.package.labels if self.package else []
        return self.api("POST", "/api/v1/telemetry", {
            "uptime_s": 60, "fw_seq": self.fw_seq, "model_seq": self.model_seq, "model_version": self.model_version,
            "windows": windows, "anomalies": anomalies, "score_avg": score_avg, "score_max": score_max,
            "threshold": float(self.package.threshold) if self.package else 0.0, "rssi": -55, "heap": 180000,
            "dropped": 0, "proc_us": 4200, "calibrated": False,
            "faults": faults if faults is not None else {**{lb: 0 for lb in labels}, "unknown": 0}}).status_code


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True)
    ap.add_argument("--id", required=True)
    ap.add_argument("--key", type=Path, help="device private key (PEM); created if missing")
    ap.add_argument("--pub", type=Path, default=ROOT / "firmware/esp32s3/main/update_pub.pem")
    ap.add_argument("--fw-seq", type=int, default=1)
    a = ap.parse_args()
    key = None
    if a.key and a.key.exists():
        key = serialization.load_pem_private_key(a.key.read_bytes(), None)
    dev = SimDevice(a.base, a.id, a.pub.read_bytes(), key=key, fw_seq=a.fw_seq)
    if a.key and not a.key.exists():
        a.key.write_bytes(dev.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        print(f"new device key in {a.key}; enroll its public key on the server:\n{dev.pubkey_pem}")
        sys.exit(0)
    print("firmware:", dev.check_firmware())
    print("model:   ", dev.check_model())
    print("telemetry:", dev.telemetry())
