"""Vibration features, version 1.

Reference implementation of firmware/esp32s3/components/core/vibe_features.c; test/host/test_core.c checks both give the
same vectors on the same raw data. Change one, change the other and bump VERSION (old models are then refused).
"""
import numpy as np

FS = 3200            # ADXL345 output data rate (Hz)
N = 1024             # samples per window per axis
HOP = 512            # 50 % overlap
AXES = 3
BANDS = 32           # FFT bins 1..512 in 32 bands of 16
PER_AXIS = BANDS + 3  # + rms, kurtosis, peak
COUNT = AXES * PER_AXIS
VERSION = 1
LSB_G = 0.0039       # ADXL345 full-resolution scale (g per LSB), same constant as the firmware driver

_HANN = (0.5 - 0.5 * np.cos(2 * np.pi * np.arange(N) / N)).astype(np.float32)  # periodic Hann


def compute(window: np.ndarray) -> np.ndarray:
    """window: (3, N) acceleration in g -> (COUNT,) float32."""
    out = np.empty(COUNT, dtype=np.float32)
    for ax in range(AXES):
        d = window[ax].astype(np.float64)
        d = d - d.mean()
        spec = np.fft.fft(d.astype(np.float32) * _HANN)
        power = spec.real ** 2 + spec.imag ** 2
        bands = power[1:513].reshape(BANDS, 16).sum(axis=1)
        m2 = np.mean(d * d)
        o = out[ax * PER_AXIS:(ax + 1) * PER_AXIS]
        o[:BANDS] = np.log10(bands / N + 1e-12)
        o[BANDS] = np.sqrt(m2)
        o[BANDS + 1] = np.mean(d ** 4) / (m2 * m2 + 1e-12)
        o[BANDS + 2] = np.abs(d).max()
    return out


def to_g(raw: np.ndarray) -> np.ndarray:
    """raw: (n, 3) int16 counts -> (n, 3) float32 g, exactly as the firmware converts."""
    return raw.astype(np.float32) * np.float32(LSB_G)


def windows(raw: np.ndarray):
    """Yield (3, N) windows in g with 50 % overlap, like the firmware's sliding buffer."""
    g = to_g(raw)
    for start in range(0, len(g) - N + 1, HOP):
        yield g[start:start + N].T


def extract(raw: np.ndarray) -> np.ndarray:
    """raw: (n, 3) int16 -> (windows, COUNT) float32."""
    rows = [compute(w) for w in windows(raw)]
    return np.stack(rows) if rows else np.empty((0, COUNT), np.float32)
