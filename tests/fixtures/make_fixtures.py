"""Generate the inputs of the C host tests (firmware/esp32s3/test/host) with the Python side of every format, so the
tests check the C code against the very tools that produce real releases.

    python tests/fixtures/make_fixtures.py [--pkg ml/out/model.pkg]

Writes tests/fixtures/out/:
    raw.bin / features.bin     int16 (n,3) samples and the float32 feature rows ml/features.py computes from them
    test_pub.pem / other_pub.pem
    manifest_cases.txt         "<file> <expected MF code>" (C reads <file>.txt and <file>.sig)
    package_cases.txt          "<file> <0 ok | -1 reject>"
    model.pkg                  a real trained package (for the TFLite Micro self-test), if --pkg exists
"""
import argparse
import re
import struct
import sys
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools")]
import features  # noqa: E402
import synth  # noqa: E402
from package import HEADER, Package, pack  # noqa: E402
from release import manifest_text, sign  # noqa: E402

OUT = Path(__file__).resolve().parent / "out"
MF = {"ok": 0, "sig": 1, "format": 2}


def key_pair(name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    (OUT / f"{name}_pub.pem").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv


def features_fixture():
    rng = np.random.default_rng(1)
    raw = np.concatenate([synth.session("normal", 1, 0.8, rng), synth.session("loose", 2, 0.8, rng),
                          synth.session("imbalance", 0, 0.8, rng)])
    (OUT / "raw.bin").write_bytes(raw.astype("<i2").tobytes())
    (OUT / "features.bin").write_bytes(features.extract(raw).astype("<f4").tobytes())


def manifest_fixtures(priv: bytes, other: bytes):
    payload = b"model-bytes" * 10
    cases = []

    def add(name, text: bytes, sig: bytes, expect: str):
        (OUT / f"{name}.txt").write_bytes(text)
        (OUT / f"{name}.sig").write_bytes(sig)
        cases.append(f"{name} {MF[expect]}")

    ok = manifest_text("model", "vibe-s3", 5, "ae-v5", payload, 2, 0.02)
    add("mf_model_ok", ok, sign(ok, priv), "ok")
    fw = manifest_text("firmware", "vibe-s3", 7, "0.7.0", payload, 0, 0)
    add("mf_fw_ok", fw, sign(fw, priv), "ok")
    add("mf_tampered", ok.replace(b"seq=5", b"seq=9"), sign(ok, priv), "sig")
    add("mf_wrong_key", ok, sign(ok, other), "sig")
    add("mf_garbage_sig", ok, b"\x30\x06\x02\x01\x01\x02\x01\x01", "sig")
    crlf = ok.replace(b"\n", b"\r\n")
    add("mf_crlf", crlf, sign(crlf, priv), "ok")
    extra = ok + b"note=unknown keys are ignored\n"
    add("mf_unknown_key", extra, sign(extra, priv), "ok")
    # Correctly signed but malformed: the parser must still refuse them.
    for name, text in {
        "mf_dup_key": ok + b"seq=6\n",
        "mf_missing_sha": b"".join(l + b"\n" for l in ok.splitlines() if not l.startswith(b"sha256")),
        "mf_bad_hex": re.sub(rb"sha256=[0-9a-f]{64}", b"sha256=" + b"z" * 64, ok),
        "mf_short_hex": re.sub(rb"sha256=[0-9a-f]{64}", b"sha256=abcd", ok),
        "mf_neg_seq": ok.replace(b"seq=5", b"seq=-5"),
        "mf_seq_overflow": ok.replace(b"seq=5", b"seq=99999999999"),
        "mf_bad_type": ok.replace(b"type=model", b"type=bootloader"),
        "mf_bad_version": ok.replace(b"version=ae-v5", b"version=ae v5;rm"),
        "mf_model_no_feat": b"".join(l + b"\n" for l in ok.splitlines() if not l.startswith(b"feature_ver")),
        "mf_bad_maxerr": ok.replace(b"max_err=0.02", b"max_err=nan"),
        "mf_zero_size": ok.replace(b"size=110", b"size=0"),
        "mf_nul": ok.replace(b"version=ae-v5", b"version=ae\0v5"),
        "mf_no_equals": ok + b"justtext\n",
        "mf_format2": ok.replace(b"format=1", b"format=2"),
    }.items():
        add(name, text, sign(text, priv), "format")
    big = ok + b"x=" + b"a" * 1100 + b"\n"
    add("mf_oversized", big, sign(big, priv), "format")
    (OUT / "manifest_cases.txt").write_text("\n".join(cases) + "\n")


def package_fixtures(real_pkg: Path | None):
    nf, ng = features.COUNT, 4
    rng = np.random.default_rng(2)
    good = Package(model=b"\x18\0\0\0TFL3" + bytes(200), mean=rng.normal(size=nf).astype(np.float32),
                   std=rng.uniform(0.5, 2, nf).astype(np.float32), threshold=1.25,
                   golden_x=rng.normal(size=(ng, nf)).astype(np.float32),
                   golden_score=rng.uniform(0, 3, ng).astype(np.float32))
    buf = bytearray(pack(good))
    cases = {"pkg_ok": (bytes(buf), 0)}

    def patched(off, fmt, value):
        b = bytearray(buf)
        struct.pack_into(fmt, b, off, value)
        return bytes(b)

    cases["pkg_bad_magic"] = (b"XMPK" + bytes(buf[4:]), -1)
    cases["pkg_bad_format"] = (patched(4, "<H", 2), -1)
    cases["pkg_zero_golden"] = (patched(8, "<H", 0), -1)
    cases["pkg_neg_threshold"] = (patched(12, "<f", -1.0), -1)
    cases["pkg_nan_threshold"] = (patched(12, "<f", float("nan")), -1)
    model_off = HEADER.unpack_from(buf)[6]
    cases["pkg_misaligned_model"] = (patched(16, "<I", model_off + 4), -1)
    cases["pkg_model_past_end"] = (patched(20, "<I", len(buf)), -1)
    cases["pkg_truncated"] = (bytes(buf[:model_off + 10]), -1)
    cases["pkg_zero_std"] = (patched(HEADER.size + 4 * nf, "<f", 0.0), -1)
    cases["pkg_nan_mean"] = (patched(HEADER.size, "<f", float("nan")), -1)
    cases["pkg_tables_overlap_model"] = (patched(16, "<I", 16), -1)
    lines = []
    for name, (data, expect) in cases.items():
        (OUT / f"{name}.bin").write_bytes(data)
        lines.append(f"{name} {expect}")
    (OUT / "package_cases.txt").write_text("\n".join(lines) + "\n")
    if real_pkg and real_pkg.exists():
        data = real_pkg.read_bytes()
        (OUT / "model.pkg").write_bytes(data)
        # Expected score of every raw.bin window, exactly as train.py scores (int8 model, reference kernels).
        from package import unpack
        from train import int8_scores
        p = unpack(data)
        raw = np.frombuffer((OUT / "raw.bin").read_bytes(), "<i2").reshape(-1, 3)
        x = (features.extract(raw) - p.mean) / p.std
        (OUT / "scores.bin").write_bytes(int8_scores(p.model, x.astype(np.float32)).astype("<f4").tobytes())


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pkg", type=Path, default=ROOT / "ml/out/model.pkg")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    priv = key_pair("test")
    other = key_pair("other")
    features_fixture()
    manifest_fixtures(priv, other)
    package_fixtures(a.pkg)
    print(f"fixtures in {OUT}")
