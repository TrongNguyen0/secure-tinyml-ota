"""Sign a firmware image or model package and lay it out for publishing.

    python tools/release.py model    ml/out/model.pkg --seq 2 --version ae-v2
    python tools/release.py firmware firmware/esp32s3/build/secure_tinyml_ota.bin --seq 2

Writes into --out (default dist/artifacts), mirroring the server:
    blobs/<sha256>.bin          the payload, content-addressed
    <class>/<type>.txt          manifest ("key=value" lines)
    <class>/<type>.sig          ECDSA P-256 / SHA-256 signature (DER) over the exact manifest bytes
Then: python tools/publish.py <user>@<pi>
"""
import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ml"))
import features  # noqa: E402
from package import unpack  # noqa: E402

NAME = re.compile(r"^[A-Za-z0-9._-]{1,23}$")
APP_DESC_MAGIC = 0xABCD5432
APP_DESC_OFFSET = 24 + 8  # esp_image_header_t + first esp_image_segment_header_t


def firmware_version(image: bytes) -> str:
    """PROJECT_VER from the esp_app_desc_t inside an ESP-IDF app image (= firmware/esp32s3/version.txt)."""
    if len(image) < APP_DESC_OFFSET + 48 or image[0] != 0xE9:
        raise ValueError("not an ESP-IDF app image")
    magic, = struct.unpack_from("<I", image, APP_DESC_OFFSET)
    if magic != APP_DESC_MAGIC:
        raise ValueError("app descriptor not found")
    return image[APP_DESC_OFFSET + 16:APP_DESC_OFFSET + 48].split(b"\0")[0].decode()


def manifest_text(kind: str, dev_class: str, seq: int, version: str, payload: bytes, min_fw_seq: int,
                  max_err: float) -> bytes:
    lines = [("format", 1), ("type", kind), ("class", dev_class), ("seq", seq), ("version", version),
             ("size", len(payload)), ("sha256", hashlib.sha256(payload).hexdigest())]
    if kind == "model":
        lines += [("min_fw_seq", min_fw_seq), ("feature_ver", features.VERSION), ("max_err", max_err)]
    return "".join(f"{k}={v}\n" for k, v in lines).encode()


def sign(text: bytes, priv_pem: bytes) -> bytes:
    key = serialization.load_pem_private_key(priv_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("signing key must be ECDSA P-256 (tools/keygen.py)")
    return key.sign(text, ec.ECDSA(hashes.SHA256()))


def release(kind: str, payload: bytes, seq: int, version: str, dev_class: str, priv_pem: bytes, out: Path,
            min_fw_seq: int = 1, max_err: float = 0.02) -> Path:
    if not NAME.match(version) or not NAME.match(dev_class):
        raise ValueError("version/class: 1-23 chars of A-Z a-z 0-9 . _ -")
    if seq < 1:
        raise ValueError("seq must be >= 1")
    if kind == "model":
        pkg = unpack(payload)
        if pkg.mean.size != features.COUNT:
            raise ValueError(f"package has {pkg.mean.size} features, firmware expects {features.COUNT}")
    elif firmware_version(payload) != str(seq):
        raise ValueError(f"image was built with version.txt={firmware_version(payload)!r}, not seq {seq}: "
                         "the device would think the update rolled back")
    text = manifest_text(kind, dev_class, seq, version, payload, min_fw_seq, max_err)
    (out / "blobs").mkdir(parents=True, exist_ok=True)
    (out / dev_class).mkdir(parents=True, exist_ok=True)
    (out / "blobs" / f"{hashlib.sha256(payload).hexdigest()}.bin").write_bytes(payload)
    (out / dev_class / f"{kind}.sig").write_bytes(sign(text, priv_pem))
    (out / dev_class / f"{kind}.txt").write_bytes(text)
    return out / dev_class / f"{kind}.txt"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("kind", choices=["model", "firmware"])
    ap.add_argument("payload", type=Path)
    ap.add_argument("--seq", type=int, required=True, help="must be greater than what devices run")
    ap.add_argument("--version", help="label shown on the dashboard (default: seq)")
    ap.add_argument("--class", dest="dev_class", default="vibe-s3")
    ap.add_argument("--min-fw-seq", type=int, default=1, help="model only: oldest firmware that can run it")
    ap.add_argument("--max-err", type=float, default=0.02, help="model only: self-test tolerance")
    ap.add_argument("--key", type=Path, default=ROOT / "keys/update_priv.pem")
    ap.add_argument("--out", type=Path, default=ROOT / "dist/artifacts")
    a = ap.parse_args()
    try:
        path = release(a.kind, a.payload.read_bytes(), a.seq, a.version or str(a.seq), a.dev_class,
                       a.key.read_bytes(), a.out, a.min_fw_seq, a.max_err)
    except (ValueError, OSError) as e:
        sys.exit(f"error: {e}")
    print(path.read_text(), end="")
    print(f"-> {a.out}  (next: python tools/publish.py <user>@<pi>)")
