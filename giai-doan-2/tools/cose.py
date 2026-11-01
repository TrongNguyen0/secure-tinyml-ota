"""COSE_Sign1 with ES256 (RFC 9052), the envelope of format-2 manifests. Mirrors components/core/cose.c."""
import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

PROTECTED = cbor2.dumps({1: -7})  # alg: ES256


def _to_be_signed(protected: bytes, payload: bytes) -> bytes:
    return cbor2.dumps(["Signature1", protected, b"", payload])


def sign1(payload: bytes, key: ec.EllipticCurvePrivateKey) -> bytes:
    der = key.sign(_to_be_signed(PROTECTED, payload), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return cbor2.dumps(cbor2.CBORTag(18, [PROTECTED, {}, payload, r.to_bytes(32, "big") + s.to_bytes(32, "big")]))


def verify1(data: bytes, pub: ec.EllipticCurvePublicKey) -> bytes:
    """Returns the payload; raises ValueError (malformed) or cryptography's InvalidSignature."""
    obj = cbor2.loads(data)
    if isinstance(obj, cbor2.CBORTag):
        if obj.tag != 18:
            raise ValueError("not COSE_Sign1")
        obj = obj.value
    if not (isinstance(obj, list) and len(obj) == 4 and isinstance(obj[0], bytes) and isinstance(obj[2], bytes)
            and isinstance(obj[3], bytes) and len(obj[3]) == 64):
        raise ValueError("malformed COSE_Sign1")
    protected, _, payload, sig = obj
    if cbor2.loads(protected).get(1) != -7:
        raise ValueError("alg is not ES256")
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    pub.verify(der, _to_be_signed(protected, payload), ec.ECDSA(hashes.SHA256()))
    return payload
