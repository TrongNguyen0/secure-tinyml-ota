"""Create the ECDSA P-256 update-signing key pair.

    python tools/keygen.py

Private key -> keys/update_priv.pem   NEVER commit, never copy to the Pi. Back it up offline in two places:
                                      if it is lost, devices in the field can never be updated again.
Public key  -> firmware/esp32s3/main/update_pub.pem   compiled into the firmware; safe to commit.
"""
import argparse
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent


def write_pair(priv_path: Path, pub_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    pub_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--priv", type=Path, default=ROOT / "keys/update_priv.pem")
    ap.add_argument("--pub", type=Path, default=ROOT / "firmware/esp32s3/main/update_pub.pem")
    ap.add_argument("--force", action="store_true", help="overwrite an existing private key")
    a = ap.parse_args()
    if a.priv.exists() and not a.force:
        sys.exit(f"{a.priv} exists. Devices trust its public key; replacing it locks them out. Use --force if sure.")
    write_pair(a.priv, a.pub)
    print(f"private: {a.priv}  (back it up offline)\npublic:  {a.pub}")
