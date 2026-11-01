"""Sign a firmware image, model package or STM32 node image and lay it out for publishing (manifest format 2).

    python tools/release.py model    ml/out/model.pkg --seq 2 --version ae-v2 [--delta-from old/model.pkg]
    python tools/release.py firmware firmware/esp32s3/build/secure_tinyml_ota.bin --seq 2 [--delta-from v1.bin]
    python tools/release.py node     firmware/stm32-node/build/zephyr/zephyr.signed.bin --seq 2 --class stm32-l476
    python tools/release.py model    ml/out/model.pkg --seq 3 --candidate      (for a staged rollout)

Writes into --out (default dist/artifacts), mirroring the server:
    blobs/<sha256>.bin        full payload (and the delta patch, if any), content-addressed
    <class>/<type>.cose       stable channel: COSE_Sign1(ES256) of the CBOR manifest, one file, one atomic rename
    <class>/candidates/<type>-<seq>.cose   with --candidate: offered only through a staged rollout
Then: python tools/publish.py <user>@<pi>   (and for a candidate: app.admin rollout start ..., see server/fota)
"""
import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools")]
import features  # noqa: E402
from cose import sign1  # noqa: E402
from delta import create_patch  # noqa: E402
from package import unpack  # noqa: E402

NAME = re.compile(r"^[A-Za-z0-9._-]{1,23}$")
TYPES = {"firmware": 1, "model": 2, "node": 3}
APP_DESC_MAGIC = 0xABCD5432
APP_DESC_OFFSET = 24 + 8  # esp_image_header_t + first esp_image_segment_header_t
MCUBOOT_MAGIC = 0x96F3B83D


def app_desc(image: bytes) -> tuple[str, int]:
    """(version, secure_version) from the esp_app_desc_t inside an ESP-IDF app image."""
    if len(image) < APP_DESC_OFFSET + 48 or image[0] != 0xE9:
        raise ValueError("not an ESP-IDF app image")
    magic, secure_version = struct.unpack_from("<II", image, APP_DESC_OFFSET)
    if magic != APP_DESC_MAGIC:
        raise ValueError("app descriptor not found")
    return image[APP_DESC_OFFSET + 16:APP_DESC_OFFSET + 48].split(b"\0")[0].decode(), secure_version


def firmware_version(image: bytes) -> str:
    return app_desc(image)[0]


def mcuboot_build(image: bytes) -> int:
    """build_num of an MCUboot image header (ih_ver = major.minor.revision+build)."""
    if len(image) < 32 or struct.unpack_from("<I", image, 0)[0] != MCUBOOT_MAGIC:
        raise ValueError("not an MCUboot image (sign it with imgtool / west sign)")
    return struct.unpack_from("<I", image, 24)[0]


def manifest(kind: str, dev_class: str, seq: int, version: str, payload: bytes, min_fw_seq: int, max_err: float,
             delta: dict | None, secure_version: int) -> bytes:
    m = {1: 2, 2: TYPES[kind], 3: dev_class, 4: seq, 5: version, 6: len(payload),
         7: hashlib.sha256(payload).digest()}
    if kind == "model":
        m |= {8: min_fw_seq, 9: features.VERSION, 10: round(max_err * 1e6)}
    if delta:
        m[11] = delta
    if kind == "firmware" and secure_version:
        m[12] = secure_version
    return cbor2.dumps(m)


def load_key(priv_pem: bytes) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(priv_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("signing key must be ECDSA P-256 (tools/keygen.py)")
    return key


def release(kind: str, payload: bytes, seq: int, version: str, dev_class: str, priv_pem: bytes, out: Path,
            min_fw_seq: int = 1, max_err: float = 0.02, delta_from: bytes | None = None,
            candidate: bool = False) -> Path:
    if not NAME.match(version) or not NAME.match(dev_class):
        raise ValueError("version/class: 1-23 chars of A-Z a-z 0-9 . _ -")
    if seq < 1:
        raise ValueError("seq must be >= 1")
    secure_version = 0
    if kind == "model":
        if unpack(payload).mean.size != features.COUNT:
            raise ValueError(f"package has {unpack(payload).mean.size} features, firmware expects {features.COUNT}")
    elif kind == "firmware":
        ver, secure_version = app_desc(payload)
        if ver != str(seq):
            raise ValueError(f"image was built with version.txt={ver!r}, not seq {seq}: "
                             "the device would think the update rolled back")
    elif mcuboot_build(payload) != seq:
        raise ValueError(f"MCUboot image build number is {mcuboot_build(payload)}, not seq {seq}")

    (out / "blobs").mkdir(parents=True, exist_ok=True)
    (out / dev_class).mkdir(parents=True, exist_ok=True)
    (out / "blobs" / f"{hashlib.sha256(payload).hexdigest()}.bin").write_bytes(payload)
    delta = None
    if delta_from is not None:
        patch = create_patch(delta_from, payload)
        if len(patch) < len(payload):  # only worth offering if smaller
            (out / "blobs" / f"{hashlib.sha256(patch).hexdigest()}.bin").write_bytes(patch)
            delta = {1: hashlib.sha256(delta_from).digest(), 2: len(delta_from), 3: len(patch),
                     4: hashlib.sha256(patch).digest()}
    body = manifest(kind, dev_class, seq, version, payload, min_fw_seq, max_err, delta, secure_version)
    path = out / dev_class / "candidates" / f"{kind}-{seq}.cose" if candidate else out / dev_class / f"{kind}.cose"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(sign1(body, load_key(priv_pem)))
    return path


def describe(cose_bytes: bytes) -> dict:
    """Human-readable manifest (no verification): for printing and the dashboard."""
    obj = cbor2.loads(cose_bytes)
    obj = obj.value if isinstance(obj, cbor2.CBORTag) else obj
    m = cbor2.loads(obj[2])
    names = {1: "format", 2: "type", 3: "class", 4: "seq", 5: "version", 6: "size", 7: "sha256", 8: "min_fw_seq",
             9: "feature_ver", 10: "max_err_ppm", 11: "delta", 12: "secure_version"}
    out = {names.get(k, str(k)): v for k, v in m.items()}
    out["type"] = {v: k for k, v in TYPES.items()}.get(out.get("type"), out.get("type"))
    if "sha256" in out:
        out["sha256"] = out["sha256"].hex()
    if isinstance(out.get("delta"), dict):
        d = out["delta"]
        out["delta"] = {"from_sha256": d[1].hex(), "from_size": d[2], "patch_size": d[3], "patch_sha256": d[4].hex()}
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("kind", choices=list(TYPES))
    ap.add_argument("payload", type=Path)
    ap.add_argument("--seq", type=int, required=True, help="must be greater than what devices run")
    ap.add_argument("--version", help="label shown on the dashboard (default: seq)")
    ap.add_argument("--class", dest="dev_class", help="default: vibe-s3 (firmware, model), stm32-l476 (node)")
    ap.add_argument("--min-fw-seq", type=int, default=1, help="model only: oldest firmware that can run it")
    ap.add_argument("--max-err", type=float, default=0.02, help="model only: self-test tolerance")
    ap.add_argument("--delta-from", type=Path, help="previous payload: also publish a detools patch from it")
    ap.add_argument("--candidate", action="store_true", help="write a rollout candidate, not the stable manifest")
    ap.add_argument("--key", type=Path, default=ROOT / "keys/update_priv.pem")
    ap.add_argument("--out", type=Path, default=ROOT / "dist/artifacts")
    a = ap.parse_args()
    dev_class = a.dev_class or ("stm32-l476" if a.kind == "node" else "vibe-s3")
    try:
        path = release(a.kind, a.payload.read_bytes(), a.seq, a.version or str(a.seq), dev_class, a.key.read_bytes(),
                       a.out, a.min_fw_seq, a.max_err, a.delta_from.read_bytes() if a.delta_from else None,
                       a.candidate)
    except (ValueError, OSError) as e:
        sys.exit(f"error: {e}")
    for k, v in describe(path.read_bytes()).items():
        print(f"{k:>14}: {v}")
    print(f"-> {path}  (next: python tools/publish.py <user>@<pi>)")
