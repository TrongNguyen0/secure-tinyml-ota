"""Generate the inputs of the C host tests (firmware/esp32s3/test/host) with the Python side of every format, so
the tests check the C code against the very tools that produce real releases.

    python tests/fixtures/make_fixtures.py [--pkg ml/out/model.pkg]

Writes tests/fixtures/out/:
    raw.bin / features.bin       int16 (n,3) samples and the float32 feature rows ml/features.py computes from them
    test_pub.pem                 key the manifest cases are signed with
    manifest_cases.txt           "<file> <expected MF code>" (C reads <file>.cose)
    package_cases.txt            "<file> <0 ok | -1 reject>"
    delta_cases.txt              "<old> <new> <patch>" detools patches made by tools/delta.py
    smp_*.bin                    SMP responses framed by the Python smp package (what Zephyr sends)
    calib_scores.bin / calib.txt scores and numpy's quantile of them
    reqsig_canonical.txt         canonical string the server builds for a known request
    model.pkg / scores.bin       a real trained package and the score of every raw.bin window, if --pkg exists
"""
import argparse
import struct
import sys
from pathlib import Path

import cbor2
import numpy as np
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools"), str(ROOT / "server/fota")]
import features  # noqa: E402
import synth  # noqa: E402
from app.reqsig import canonical  # noqa: E402
from cose import PROTECTED, sign1  # noqa: E402
from delta import create_patch  # noqa: E402
from package import HEADER, Package, pack  # noqa: E402
from release import manifest  # noqa: E402

OUT = Path(__file__).resolve().parent / "out"
MF = {"ok": 0, "sig": 1, "format": 2}


def raw_sign1(payload: bytes, key, protected: bytes = PROTECTED, tag=18) -> bytes:
    """sign1 with knobs, to build envelopes the real tool never would."""
    tbs = cbor2.dumps(["Signature1", protected, b"", payload])
    r, s = decode_dss_signature(key.sign(tbs, ec.ECDSA(hashes.SHA256())))
    body = [protected, {}, payload, r.to_bytes(32, "big") + s.to_bytes(32, "big")]
    return cbor2.dumps(cbor2.CBORTag(tag, body) if tag is not None else body)


def features_fixture():
    rng = np.random.default_rng(1)
    raw = np.concatenate([synth.session("normal", 1, 0.8, rng), synth.session("loose", 2, 0.8, rng),
                          synth.session("imbalance", 0, 0.8, rng)])
    (OUT / "raw.bin").write_bytes(raw.astype("<i2").tobytes())
    (OUT / "features.bin").write_bytes(features.extract(raw).astype("<f4").tobytes())


def manifest_fixtures(key, other):
    (OUT / "test_pub.pem").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    payload = b"model-bytes" * 10
    delta = {1: bytes(range(32)), 2: 1000, 3: 50, 4: bytes(range(32, 64))}
    model = manifest("model", "vibe-s3", 5, "ae-v5", payload, 2, 0.02, delta, 0)
    fw = manifest("firmware", "vibe-s3", 7, "0.7.0", payload, 0, 0, None, 3)
    node = manifest("node", "stm32-l476", 4, "n4", payload, 0, 0, None, 0)
    cases = []

    def add(name, data: bytes, expect: str):
        (OUT / f"{name}.cose").write_bytes(data)
        cases.append(f"{name} {MF[expect]}")

    add("mf_model_ok", sign1(model, key), "ok")
    add("mf_fw_ok", sign1(fw, key), "ok")
    add("mf_node_ok", sign1(node, key), "ok")
    add("mf_untagged", raw_sign1(model, key, tag=None), "ok")
    m = cbor2.loads(model)
    add("mf_unknown_key", sign1(cbor2.dumps(m | {99: 1.5, 100: [1, {"a": b"x"}]}), key), "ok")
    env = bytearray(sign1(model, key))
    env[env.index(b"ae-v5")] ^= 1  # flip a bit inside the signed payload
    add("mf_tampered", bytes(env), "sig")
    add("mf_wrong_key", sign1(model, other), "sig")
    sig_env = cbor2.loads(sign1(model, key)).value
    sig_env[3] = bytes(64)
    add("mf_zero_sig", cbor2.dumps(cbor2.CBORTag(18, sig_env)), "sig")
    # Envelopes that are not acceptable COSE_Sign1/ES256: rejected before any crypto.
    add("mf_alg_es384", raw_sign1(model, key, cbor2.dumps({1: -35})), "format")
    add("mf_crit_header", raw_sign1(model, key, cbor2.dumps({1: -7, 2: [99]})), "format")
    add("mf_tag17", raw_sign1(model, key, tag=17), "format")
    add("mf_truncated", sign1(model, key)[:-5], "format")
    add("mf_trailing", sign1(model, key) + b"\x00", "format")
    add("mf_indefinite", b"\xd2\x9f" + sign1(model, key)[2:] + b"\xff", "format")  # same items, 9f..ff array
    add("mf_short_sig", cbor2.dumps(cbor2.CBORTag(18, [PROTECTED, {}, model, bytes(63)])), "format")
    add("mf_huge_count", b"\xd2\x9b\xff\xff\xff\xff\xff\xff\xff\xff", "format")
    add("mf_oversized", sign1(cbor2.dumps(m | {99: b"a" * 1100}), key), "format")
    # Correctly signed but malformed manifests: the parser must still refuse them.
    dup = cbor2.dumps(m)
    dup = bytes([dup[0] + 1]) + dup[1:] + cbor2.dumps(4) + cbor2.dumps(6)  # one more entry: key 4 (seq) again
    bad = {
        "mf_dup_key": dup,
        "mf_missing_sha": cbor2.dumps({k: v for k, v in m.items() if k != 7}),
        "mf_short_sha": cbor2.dumps(m | {7: b"\x01" * 31}),
        "mf_format1": cbor2.dumps(m | {1: 1}),
        "mf_bad_type": cbor2.dumps(m | {2: 9}),
        "mf_bad_version": cbor2.dumps(m | {5: "ae v5;rm"}),
        "mf_neg_seq": cbor2.dumps(m | {4: -5}),
        "mf_seq_overflow": cbor2.dumps(m | {4: 2 ** 40}),
        "mf_zero_size": cbor2.dumps(m | {6: 0}),
        "mf_model_no_feat": cbor2.dumps({k: v for k, v in m.items() if k != 9}),
        "mf_maxerr_zero": cbor2.dumps(m | {10: 0}),
        "mf_delta_incomplete": cbor2.dumps(m | {11: {1: bytes(32), 2: 10}}),
        "mf_text_key": cbor2.dumps(m | {"seq": 9}),
        "mf_not_map": cbor2.dumps([1, 2, 3]),
        "mf_depth_bomb": cbor2.dumps(m | {99: [[[[[[[[[[[[1]]]]]]]]]]]]}),
    }
    for name, body in bad.items():
        add(name, sign1(body, key), "format")
    (OUT / "manifest_cases.txt").write_text("\n".join(cases) + "\n")


def package_fixtures(real_pkg: Path | None):
    nf, ng = features.COUNT, 4
    rng = np.random.default_rng(2)
    good = Package(model=b"\x18\0\0\0TFL3" + bytes(200), mean=rng.normal(size=nf).astype(np.float32),
                   std=rng.uniform(0.5, 2, nf).astype(np.float32), threshold=1.25,
                   golden_x=rng.normal(size=(ng, nf)).astype(np.float32),
                   golden_score=rng.uniform(0, 3, ng).astype(np.float32),
                   classifier=b"\x18\0\0\0TFL3" + bytes(100), labels=["imbalance", "loose"],
                   golden_class=np.array([0, 1, 1, 0], np.float32))
    buf = bytearray(pack(good))
    no_clf = pack(Package(good.model, good.mean, good.std, 1.25, good.golden_x, good.golden_score))
    cases = {"pkg_ok": (bytes(buf), 0), "pkg_ok_no_classifier": (no_clf, 0)}
    head = HEADER.unpack_from(buf)
    model_off, clf_off = head[6], head[8]
    floats = 2 * nf + ng * nf + 2 * ng
    labels_off = HEADER.size + 4 * floats

    def patched(off, fmt, value, base=buf):
        b = bytearray(base)
        struct.pack_into(fmt, b, off, value)
        return bytes(b)

    cases |= {
        "pkg_bad_magic": (b"XMPK" + bytes(buf[4:]), -1),
        "pkg_format1": (patched(4, "<H", 1), -1),
        "pkg_zero_golden": (patched(8, "<H", 0), -1),
        "pkg_one_class": (patched(10, "<H", 1), -1),
        "pkg_neg_threshold": (patched(12, "<f", -1.0), -1),
        "pkg_nan_threshold": (patched(12, "<f", float("nan")), -1),
        "pkg_misaligned_model": (patched(16, "<I", model_off + 4), -1),
        "pkg_model_past_end": (patched(20, "<I", len(buf)), -1),
        "pkg_clf_overlaps_model": (patched(24, "<I", model_off), -1),
        "pkg_clf_misaligned": (patched(24, "<I", clf_off + 4), -1),
        "pkg_truncated": (bytes(buf[:clf_off + 10]), -1),
        "pkg_zero_std": (patched(HEADER.size + 4 * nf, "<f", 0.0), -1),
        "pkg_nan_mean": (patched(HEADER.size, "<f", float("nan")), -1),
        "pkg_class_out_of_range": (patched(HEADER.size + 4 * (floats - 1), "<f", 2.0), -1),
        "pkg_class_fractional": (patched(HEADER.size + 4 * (floats - 1), "<f", 0.5), -1),
        "pkg_label_unterminated": (patched(labels_off, "16s", b"x" * 16), -1),
        "pkg_label_html": (patched(labels_off, "16s", b"<b>x</b>"), -1),
        "pkg_tables_overlap_model": (patched(16, "<I", 16), -1),
        "pkg_clf_without_classes": (patched(28, "<I", 8, patched(24, "<I", 16, no_clf)), -1),
    }
    lines = []
    for name, (data, expect) in cases.items():
        (OUT / f"{name}.bin").write_bytes(data)
        lines.append(f"{name} {expect}")
    (OUT / "package_cases.txt").write_text("\n".join(lines) + "\n")
    if real_pkg and real_pkg.exists():
        from package import unpack
        from train import int8_outputs, int8_scores
        data = real_pkg.read_bytes()
        (OUT / "model.pkg").write_bytes(data)
        p = unpack(data)
        raw = np.frombuffer((OUT / "raw.bin").read_bytes(), "<i2").reshape(-1, 3)
        x = ((features.extract(raw) - p.mean) / p.std).astype(np.float32)
        (OUT / "scores.bin").write_bytes(int8_scores(p.model, x).astype("<f4").tobytes())
        if p.labels:  # class the int8 classifier picks for every window
            (OUT / "classes.bin").write_bytes(int8_outputs(p.classifier, x).argmax(axis=1).astype("<i4").tobytes())


def delta_fixtures():
    rng = np.random.default_rng(3)
    old = bytearray(rng.integers(0, 40, 60000, dtype=np.uint8).tobytes())  # compressible, like code
    new = bytearray(old)
    new[1000:1000] = b"inserted block " * 20       # insertion shifts everything after it
    del new[20000:20500]                           # deletion
    for i in range(30000, 30400, 7):
        new[i] ^= 0x55                              # scattered edits
    new += b"appended tail" * 50
    pairs = {"delta_bin": (bytes(old), bytes(new))}
    pkg = ROOT / "ml/out/model.pkg"
    if pkg.exists():  # a retrained model: same layout, different numbers
        from package import pack as pk, unpack
        p = unpack(pkg.read_bytes())
        p.threshold *= 1.1
        p.golden_score = (p.golden_score * 1.01).astype(np.float32)
        pairs["delta_model"] = (pkg.read_bytes(), pk(p))
    lines = []
    for name, (a, b) in pairs.items():
        (OUT / f"{name}_old.bin").write_bytes(a)
        (OUT / f"{name}_new.bin").write_bytes(b)
        patch = create_patch(a, b)
        (OUT / f"{name}_patch.bin").write_bytes(patch)
        lines.append(f"{name}_old.bin {name}_new.bin {name}_patch.bin")
        print(f"  {name}: new {len(b)} bytes, patch {len(patch)} bytes ({len(patch) / len(b):.1%})")
    (OUT / "delta_cases.txt").write_text("\n".join(lines) + "\n")


def smp_fixtures():
    import smp.image_management as im
    import smp.packet as packet

    def framed(msg) -> bytes:
        return b"console noise\n" + b"".join(packet.encode(msg.BYTES)) + b"more noise\n"

    (OUT / "smp_rsp_upload.bin").write_bytes(framed(im.ImageUploadWriteResponse(off=1536, sequence=7)))
    images = [im.ImageState(slot=0, version="0.0.0.4", hash=bytes(range(32)), bootable=True, pending=False,
                            confirmed=True, active=True, permanent=False),
              im.ImageState(slot=1, version="0.0.0.5", hash=bytes(range(100, 132)), bootable=True, pending=True,
                            confirmed=False, active=False, permanent=False)]
    (OUT / "smp_rsp_state.bin").write_bytes(framed(im.ImageStatesReadResponse(images=images, sequence=8)))


def misc_fixtures():
    scores = np.random.default_rng(4).gamma(2.0, 0.2, 300).astype(np.float32)
    (OUT / "calib_scores.bin").write_bytes(scores.astype("<f4").tobytes())
    (OUT / "calib.txt").write_text(f"{np.quantile(scores, 0.995):.9g} {np.quantile(scores, 0.5):.9g}\n")
    (OUT / "reqsig_canonical.txt").write_bytes(canonical("POST", "/api/v1/telemetry", 1234567890123,
                                                         b'{"uptime_s":5}'))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pkg", type=Path, default=ROOT / "ml/out/model.pkg")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*"):
        old.unlink()
    key, other = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    features_fixture()
    manifest_fixtures(key, other)
    package_fixtures(a.pkg)
    delta_fixtures()
    smp_fixtures()
    misc_fixtures()
    print(f"fixtures in {OUT}")
