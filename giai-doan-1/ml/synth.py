"""Synthetic fan-vibration sessions, so the whole pipeline can be built and tested before the hardware exists.

Physics-inspired, not a substitute for real data: a 7-blade fan at three speeds, 1x rotation, blade-pass tones and
noise; "imbalance" adds a strong 1x component, "loose" adds rotation harmonics and impacts that ring a structural
mode. Output has the same format as ml/collect.py (int16 ADXL345 counts + JSON metadata).

    python ml/synth.py --out ml/data --sessions 40
"""
import argparse
import json
from pathlib import Path

import numpy as np

from features import FS, LSB_G

STATES = ("normal", "imbalance", "loose")
SPEED_HZ = {0: 20.0, 1: 28.0, 2: 36.0}  # rotation frequency per speed step
BLADES = 7


def session(state: str, speed: int, seconds: float, rng: np.random.Generator) -> np.ndarray:
    n = int(seconds * FS)
    t = np.arange(n) / FS
    f = SPEED_HZ[speed] * rng.uniform(0.97, 1.03)
    amp = rng.uniform(0.02, 0.04)
    x = np.zeros((n, 3))
    for ax in range(3):
        ph = rng.uniform(0, 2 * np.pi, 8)
        sig = (0.3 * amp * np.sin(2 * np.pi * f * t + ph[0])
               + amp * np.sin(2 * np.pi * BLADES * f * t + ph[1])
               + 0.4 * amp * np.sin(2 * np.pi * 2 * BLADES * f * t + ph[2])
               + 0.15 * amp * np.sin(2 * np.pi * 100 * t + ph[3]))  # mains hum through the supply
        if state == "imbalance" and ax < 2:  # radial axes
            sig += amp * rng.uniform(2.5, 5.0) * np.sin(2 * np.pi * f * t + ph[4])
        if state == "loose":
            for k in range(2, 7):
                sig += amp * rng.uniform(0.6, 1.4) / k * np.sin(2 * np.pi * k * f * t + ph[k])
            ring = rng.uniform(700, 1100)
            tau = np.arange(int(0.02 * FS)) / FS
            burst = rng.uniform(0.1, 0.2) * np.exp(-tau / 0.004) * np.sin(2 * np.pi * ring * tau)
            for start in (np.arange(0, seconds, 1 / f) * FS).astype(int):
                end = min(n, start + len(burst))
                sig[start:end] += burst[:end - start] * rng.uniform(0.5, 1.0)
        sig += rng.normal(0, 0.008, n)
        x[:, ax] = sig * rng.uniform(0.7, 1.3)
    x[:, 2] += 1.0  # gravity
    return np.clip(np.round(x / LSB_G), -4096, 4095).astype(np.int16)  # 13-bit full resolution


def write(out: Path, sessions_per_state: int, seconds: float, seed: int) -> None:
    out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)
    for state in STATES:
        count = sessions_per_state if state == "normal" else max(1, sessions_per_state // 2)
        for i in range(count):
            speed = i % 3
            sid = f"syn-{state}-{i:02d}"
            np.save(out / f"{sid}.npy", session(state, speed, seconds, rng))
            meta = {"state": state, "speed": speed, "fs": FS, "lsb_g": LSB_G, "source": "synthetic", "seed": seed}
            (out / f"{sid}.json").write_text(json.dumps(meta, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=Path("ml/data"))
    ap.add_argument("--sessions", type=int, default=40, help="normal sessions; each fault gets half")
    ap.add_argument("--seconds", type=float, default=20.0)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    write(a.out, a.sessions, a.seconds, a.seed)
    print(f"wrote synthetic sessions to {a.out}")
