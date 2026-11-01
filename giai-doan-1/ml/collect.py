"""Record raw vibration from a device in collect mode.

    python tools/provision.py set vibe-1a2b mode=collect        (device reboots into collect mode)
    python ml/collect.py --port COM5 --state normal --speed 1 --seconds 60
    python ml/collect.py --port COM5 --state imbalance --speed 1 --seconds 60 --note "2 g tape at blade tip"
    python tools/provision.py set vibe-1a2b mode=run            (back to normal operation)

Frames (firmware/esp32s3/main/sensor.h): A5 5A | u32 seq | u16 n | n x (i16 x,y,z) | u16 sum of data bytes.
Writes <out>/<state>-s<speed>-<timestamp>.npy (int16, (n,3)) + .json, the format ml/train.py reads.
"""
import argparse
import json
import struct
import time
from pathlib import Path

import numpy as np

MAGIC = b"\xA5\x5A"
MAX_N = 32


def parse(buf: bytearray):
    """Extract complete, checksum-valid frames from buf (consumed in place). Returns [(seq, samples)]."""
    frames = []
    while True:
        i = buf.find(MAGIC)
        if i < 0:
            del buf[:max(0, len(buf) - 1)]  # keep a trailing A5
            return frames
        del buf[:i]
        if len(buf) < 8:
            return frames
        seq, n = struct.unpack_from("<IH", buf, 2)
        if not 0 < n <= MAX_N:
            del buf[:2]  # false sync inside data or boot log
            continue
        total = 8 + 6 * n + 2
        if len(buf) < total:
            return frames
        data = bytes(buf[8:8 + 6 * n])
        checksum, = struct.unpack_from("<H", buf, 8 + 6 * n)
        if sum(data) & 0xFFFF != checksum:
            del buf[:2]
            continue
        frames.append((seq, np.frombuffer(data, "<i2").reshape(n, 3)))
        del buf[:total]


def main():
    import serial  # pyserial; imported here so parse() is testable without it

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True)
    ap.add_argument("--baud", type=int, default=921600)
    ap.add_argument("--state", required=True, help="normal | imbalance | loose | <new fault>")
    ap.add_argument("--speed", type=int, required=True)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--note", default="")
    ap.add_argument("--out", type=Path, default=Path("ml/data"))
    a = ap.parse_args()

    chunks, buf, last_seq, lost_frames = [], bytearray(), None, 0
    total = 0
    with serial.Serial(a.port, a.baud, timeout=0.2) as port:
        port.reset_input_buffer()
        end = time.time() + a.seconds
        while time.time() < end:
            buf += port.read(8192)
            for seq, samples in parse(buf):
                if last_seq is not None and seq != (last_seq + 1) & 0xFFFFFFFF:
                    lost_frames += (seq - last_seq - 1) & 0xFFFFFFFF
                last_seq = seq
                chunks.append(samples)
                total += len(samples)
            print(f"\r{total} samples, {lost_frames} frames lost", end="", flush=True)
    print()
    if not chunks:
        raise SystemExit("no frames received: is the device in collect mode, port/baud right?")
    a.out.mkdir(parents=True, exist_ok=True)
    sid = f"{a.state}-s{a.speed}-{time.strftime('%Y%m%d-%H%M%S')}"
    np.save(a.out / f"{sid}.npy", np.concatenate(chunks))
    meta = {"state": a.state, "speed": a.speed, "fs": 3200, "lsb_g": 0.0039, "source": "adxl345",
            "lost_frames": lost_frames, "note": a.note, "recorded": time.strftime("%Y-%m-%d %H:%M:%S")}
    (a.out / f"{sid}.json").write_text(json.dumps(meta, indent=2))
    print(f"saved {a.out / sid}.npy ({total / 3200:.1f} s)")
    if lost_frames:
        print("WARNING: frames were lost on the serial link; check the cable/baud before using this session")


if __name__ == "__main__":
    main()
