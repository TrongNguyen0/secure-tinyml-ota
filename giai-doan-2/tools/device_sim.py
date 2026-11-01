"""Simulated device: runs the firmware's update protocol against a real server, for end-to-end tests and demos
without hardware. Mirrors firmware/esp32s3/main/updater.c (the C logic itself is tested in firmware/.../test/host).

    python tools/device_sim.py --base https://example.com/fota --id sim01 --token <token> [--fw-seq 1]
"""
import argparse
import hashlib
import sys
from pathlib import Path

import httpx
import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools")]
import features  # noqa: E402
from package import unpack  # noqa: E402
from release import firmware_version  # noqa: E402

REQUIRED = {"format", "type", "class", "seq", "version", "size", "sha256"}
SLOT_SIZE = {"model": 0x100000, "firmware": 0x300000}  # partitions.csv


class SimDevice:
    def __init__(self, base: str, dev_id: str, token: str, pub_pem: bytes, dev_class="vibe-s3", fw_seq=1):
        self.base, self.dev_class, self.fw_seq = base.rstrip("/"), dev_class, fw_seq
        self.pub = serialization.load_pem_public_key(pub_pem)
        self.http = httpx.Client(timeout=15, headers={"X-Device-Id": dev_id, "Authorization": f"Bearer {token}"})
        self.model_seq, self.model_version, self.package = 0, "", None

    def _event(self, kind, seq, result, reason="", ms=0) -> int:
        body = {"kind": kind, "seq": seq, "result": result, "reason": reason, "duration_ms": ms}
        return self.http.post(f"{self.base}/api/v1/events", json=body).status_code

    def manifest(self, kind):
        """('absent'|'bad_signature'|'bad_format'|'ok', fields)"""
        r = self.http.get(f"{self.base}/artifacts/{self.dev_class}/{kind}.txt")
        if r.status_code == 404:
            return "absent", None
        r.raise_for_status()
        sig = self.http.get(f"{self.base}/artifacts/{self.dev_class}/{kind}.sig")
        if sig.status_code != 200 or len(r.content) >= 1024:
            return ("bad_signature" if sig.status_code == 404 else "bad_format"), None
        try:  # signature first, parse after
            self.pub.verify(sig.content, r.content, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return "bad_signature", None
        fields = {}
        for line in r.content.decode().splitlines():
            if not line:
                continue
            key, sep, value = line.partition("=")
            if not sep or key in fields:
                return "bad_format", None
            fields[key] = value
        if not REQUIRED <= fields.keys() or fields["format"] != "1":
            return "bad_format", None
        return "ok", fields

    def _policy(self, m, kind, installed) -> str | None:
        if m["type"] != kind:
            return "wrong_type"
        if m["class"] != self.dev_class:
            return "wrong_class"
        if int(m["seq"]) <= installed:
            return "not_newer"
        if int(m["size"]) > SLOT_SIZE[kind]:
            return "too_large"
        if kind == "model" and int(m["min_fw_seq"]) > self.fw_seq:
            return "needs_newer_firmware"
        if kind == "model" and int(m["feature_ver"]) != features.VERSION:
            return "feature_mismatch"
        return None

    def _download(self, m) -> bytes | None:
        blob = self.http.get(f"{self.base}/artifacts/blobs/{m['sha256']}.bin").content
        return blob if len(blob) == int(m["size"]) and hashlib.sha256(blob).hexdigest() == m["sha256"] else None

    def check_model(self) -> tuple[str, str]:
        """Returns (result, reason) like the event the device posts; ('none', why) when nothing is done."""
        state, m = self.manifest("model")
        if state == "absent":
            return "none", "absent"
        if state != "ok":
            self._event("model_update", 0, "rejected", state)
            return "rejected", state
        reason = self._policy(m, "model", self.model_seq)
        seq = int(m["seq"])
        if reason == "not_newer":
            return "none", reason
        if reason:
            self._event("model_update", seq, "rejected", reason)
            return "rejected", reason
        blob = self._download(m)
        if blob is None:
            self._event("model_update", seq, "rejected", "hash_mismatch")
            return "rejected", "hash_mismatch"
        try:
            pkg = unpack(blob)
        except Exception:  # noqa: BLE001 - any parse failure is a bad package
            self._event("model_update", seq, "rejected", "bad_package")
            return "rejected", "bad_package"
        err = self.selftest(pkg)
        if not err <= float(m["max_err"]):
            self._event("model_update", seq, "rejected", f"selftest err={err:.4f}")
            return "rejected", "selftest"
        self.model_seq, self.model_version, self.package = seq, m["version"], pkg
        self._event("model_update", seq, "ok", f"selftest_err={err:.4f}")
        return "ok", ""

    @staticmethod
    def selftest(pkg) -> float:
        from train import int8_scores  # TensorFlow, only needed here
        x = ((pkg.golden_x - pkg.mean) / pkg.std).astype(np.float32)
        s = int8_scores(pkg.model, x)
        return float(np.max(np.abs(s - pkg.golden_score) / np.maximum(np.abs(pkg.golden_score), 1.0)))

    def check_firmware(self) -> tuple[str, str]:
        state, m = self.manifest("firmware")
        if state == "absent":
            return "none", "absent"
        if state != "ok":
            self._event("fw_update", 0, "rejected", state)
            return "rejected", state
        reason = self._policy(m, "firmware", self.fw_seq)
        seq = int(m["seq"])
        if reason == "not_newer":
            return "none", reason
        if reason:
            self._event("fw_update", seq, "rejected", reason)
            return "rejected", reason
        blob = self._download(m)
        if blob is None:
            self._event("fw_update", seq, "rejected", "hash_mismatch")
            return "rejected", "hash_mismatch"
        # "Reboot": the new image runs, its version.txt becomes the firmware seq; mismatch = rolled back.
        try:
            booted = int(firmware_version(blob))
        except ValueError:
            booted = None
        if booted != seq:
            self._event("fw_update", seq, "rolled_back", "boot_failed_or_selfcheck")
            return "rolled_back", "image"
        self.fw_seq = seq
        self._event("fw_update", seq, "ok")
        return "ok", ""

    def telemetry(self, windows=60, anomalies=0, score_avg=0.3, score_max=0.8) -> int:
        body = {"uptime_s": 60, "fw_seq": self.fw_seq, "model_seq": self.model_seq,
                "model_version": self.model_version, "windows": windows, "anomalies": anomalies,
                "score_avg": score_avg, "score_max": score_max,
                "threshold": float(self.package.threshold) if self.package else 0.0,
                "rssi": -55, "heap": 180000, "dropped": 0, "proc_us": 4200}
        return self.http.post(f"{self.base}/api/v1/telemetry", json=body).status_code


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True)
    ap.add_argument("--id", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--pub", type=Path, default=ROOT / "firmware/esp32s3/main/update_pub.pem")
    ap.add_argument("--fw-seq", type=int, default=1)
    a = ap.parse_args()
    dev = SimDevice(a.base, a.id, a.token, a.pub.read_bytes(), fw_seq=a.fw_seq)
    print("firmware:", dev.check_firmware())
    print("model:   ", dev.check_model())
    print("telemetry:", dev.telemetry())
