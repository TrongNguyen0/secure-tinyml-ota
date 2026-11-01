"""Model package format 2, the Python side of firmware/esp32s3/components/core/package.h (layout documented there).

Format 2 adds an optional fault classifier next to the anomaly autoencoder: labels, the classifier flatbuffer and,
for each golden vector, the class the int8 classifier must reproduce.
"""
import struct
from dataclasses import dataclass, field

import numpy as np

MAGIC = b"TMPK"
HEADER = struct.Struct("<4sHHHHfIIII")  # magic, format, n_features, n_golden, n_classes, threshold, model off/len,
#                                         classifier off/len
LABEL = 16  # bytes per class name, zero padded


@dataclass
class Package:
    model: bytes
    mean: np.ndarray
    std: np.ndarray
    threshold: float
    golden_x: np.ndarray       # (n_golden, n_features) raw features
    golden_score: np.ndarray   # (n_golden,) autoencoder scores of the int8 model
    classifier: bytes = b""
    labels: list[str] = field(default_factory=list)
    golden_class: np.ndarray = field(default_factory=lambda: np.zeros(0, np.float32))  # (n_golden,) class index


def _align(buf: bytes) -> bytes:
    return buf + b"\0" * (-len(buf) % 16)  # TFLite Micro wants flatbuffers 16-byte aligned


def pack(p: Package) -> bytes:
    nf, ng, nc = p.mean.size, p.golden_score.size, len(p.labels)
    if nc and (not p.classifier or len(p.golden_class) != ng):
        raise ValueError("a classifier needs its flatbuffer and one golden class per golden vector")
    gc = p.golden_class if nc else np.zeros(0, np.float32)
    tables = b"".join(np.ascontiguousarray(a, dtype="<f4").tobytes()
                      for a in (p.mean, p.std, p.golden_x, p.golden_score, gc))
    labels = b"".join(name.encode()[:LABEL - 1].ljust(LABEL, b"\0") for name in p.labels)
    body = _align(bytes(HEADER.size) + tables + labels)
    model_off = len(body)
    body = _align(body + p.model)
    clf_off = len(body) if nc else 0
    body += p.classifier if nc else b""
    head = HEADER.pack(MAGIC, 2, nf, ng, nc, float(p.threshold), model_off, len(p.model), clf_off,
                       len(p.classifier) if nc else 0)
    return head + body[HEADER.size:]


def unpack(buf: bytes) -> Package:
    magic, fmt, nf, ng, nc, thr, off, mlen, coff, clen = HEADER.unpack_from(buf)
    if magic != MAGIC or fmt != 2:
        raise ValueError("not a format-2 model package")
    count = 2 * nf + ng * nf + ng + (ng if nc else 0)
    f = np.frombuffer(buf, dtype="<f4", count=count, offset=HEADER.size)
    lab_off = HEADER.size + 4 * count
    labels = [buf[lab_off + i * LABEL:lab_off + (i + 1) * LABEL].split(b"\0")[0].decode() for i in range(nc)]
    i = 2 * nf + ng * nf
    return Package(model=bytes(buf[off:off + mlen]), mean=f[:nf], std=f[nf:2 * nf], threshold=thr,
                   golden_x=f[2 * nf:i].reshape(ng, nf), golden_score=f[i:i + ng],
                   classifier=bytes(buf[coff:coff + clen]) if nc else b"", labels=labels,
                   golden_class=f[i + ng:i + 2 * ng] if nc else np.zeros(0, np.float32))
