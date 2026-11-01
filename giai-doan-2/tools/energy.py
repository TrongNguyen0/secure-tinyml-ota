"""Energy of each update, measured by the STM32 node (INA219 in series with the ESP32-S3 supply).

    python tools/energy.py --port COM7 [--seconds 600] [--csv energy.csv]
    python tools/energy.py --file energy.csv            (analyse a saved log)

The node streams "t_us,bus_mV,current_uA,marker" lines (firmware/stm32-node). The ESP32-S3 holds the marker high
from install_begin() to install_finish() (CONFIG_APP_PIN_ENERGY_MARKER), so every high interval is one update:
its duration, energy (integral of V*I, trapezoid rule), average power and peak current are printed. Compare full vs
delta and Wi-Fi vs BLE by running the same release both ways.
"""
import argparse
import sys
import time
from pathlib import Path


def parse(lines):
    for line in lines:
        parts = line.strip().split(",")
        if len(parts) != 4 or line.startswith("#"):
            continue
        try:
            yield int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
        except ValueError:
            continue  # torn line


def intervals(rows):
    """[(start_s, duration_s, energy_mJ, avg_mW, peak_mA)] for every run of marker == 1."""
    out, cur, prev = [], None, None
    for t, mv, ua, m in rows:
        p_mw = mv * ua / 1e6
        if m and cur is None:
            cur = {"start": t, "energy": 0.0, "peak": ua, "last": (t, p_mw)}
        elif m and cur:
            t0, p0 = cur["last"]
            cur["energy"] += (p0 + p_mw) / 2 * (t - t0) / 1e6  # mW * s = mJ
            cur["peak"] = max(cur["peak"], ua)
            cur["last"] = (t, p_mw)
        elif not m and cur:
            dur = (prev - cur["start"]) / 1e6
            out.append((cur["start"] / 1e6, dur, cur["energy"], cur["energy"] / dur if dur else 0.0, cur["peak"] / 1e3))
            cur = None
        prev = t
    return out


def report(rows):
    found = intervals(rows)
    if not found:
        print("no update (marker high) in this log")
    for i, (start, dur, mj, mw, peak) in enumerate(found, 1):
        print(f"update {i}: t={start:9.2f} s  {dur:7.2f} s  {mj:9.1f} mJ  avg {mw:7.1f} mW  peak {peak:6.1f} mA")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port")
    ap.add_argument("--baud", type=int, default=460800)
    ap.add_argument("--seconds", type=float, default=600)
    ap.add_argument("--csv", type=Path, help="also save the raw log")
    ap.add_argument("--file", type=Path, help="analyse a saved log instead of a port")
    a = ap.parse_args()
    if a.file:
        report(parse(a.file.read_text().splitlines()))
        sys.exit(0)
    if not a.port:
        sys.exit("--port or --file")
    import serial
    lines = []
    with serial.Serial(a.port, a.baud, timeout=0.5) as port:
        end = time.time() + a.seconds
        while time.time() < end:
            lines += port.read(16384).decode(errors="replace").splitlines(keepends=False)
    if a.csv:
        a.csv.write_text("\n".join(lines) + "\n")
    report(parse(lines))
