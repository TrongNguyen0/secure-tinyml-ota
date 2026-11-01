"""Model package format, the Python side of firmware/esp32s3/components/core/package.h (layout documented there)."""
import struct
from dataclasses import dataclass

import numpy as np

MAGIC = b"TMPK"
HEADER = struct.Struct("<4sHHHHfII")  # magic, format, n_features, n_golden, reserved, threshold, model_off, model_len


@dataclass
class Package:
    model: bytes
    mean: np.ndarray
    std: np.ndarray
    threshold: float
    golden_x: np.ndarray      # (n_golden, n_features) raw features
    golden_score: np.ndarray  # (n_golden,)


def pack(p: Package) -> bytes:
    nf, ng = p.mean.size, p.golden_score.size
    tables = b"".join(np.ascontiguousarray(a, dtype="<f4").tobytes()
                      for a in (p.mean, p.std, p.golden_x, p.golden_score))
    model_off = HEADER.size + len(tables)
    model_off += -model_off % 16  # TFLite Micro wants the flatbuffer 16-byte aligned
    head = HEADER.pack(MAGIC, 1, nf, ng, 0, float(p.threshold), model_off, len(p.model))
    body = head + tables
    return body + b"\0" * (model_off - len(body)) + p.model


def unpack(buf: bytes) -> Package:
    magic, fmt, nf, ng, _, thr, off, mlen = HEADER.unpack_from(buf)
    if magic != MAGIC or fmt != 1:
        raise ValueError("not a model package")
    f = np.frombuffer(buf, dtype="<f4", count=2 * nf + ng * nf + ng, offset=HEADER.size)
    return Package(model=bytes(buf[off:off + mlen]), mean=f[:nf], std=f[nf:2 * nf], threshold=thr,
                   golden_x=f[2 * nf:2 * nf + ng * nf].reshape(ng, nf), golden_score=f[2 * nf + ng * nf:])
