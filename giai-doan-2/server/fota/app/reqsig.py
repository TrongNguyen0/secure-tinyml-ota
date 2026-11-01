"""Verification of device-signed requests: the server side of firmware/.../components/core/reqsig.h.
Depends only on `cryptography`, so the C host tests can cross-check against it."""
import base64
import binascii
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def canonical(method: str, path: str, counter: int, body: bytes) -> bytes:
    return f"{method}\n{path}\n{counter}\n{hashlib.sha256(body).hexdigest()}".encode()


def load_device_key(pem: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(pem.encode())
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("device keys are ECDSA P-256")
    return key


def verify(pub_pem: str, method: str, path: str, counter: int, body: bytes, sig_b64: str) -> bool:
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        load_device_key(pub_pem).verify(sig, canonical(method, path, counter, body), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, binascii.Error):
        return False
