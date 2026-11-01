"""Update a device over BLE with a released, signed manifest (same verification on the device as over Wi-Fi).

    python tools/ble_update.py vibe-1a2b dist/artifacts/vibe-s3/model.cose
    python tools/ble_update.py vibe-1a2b dist/artifacts/vibe-s3/firmware.cose --delta     (send the patch)

Protocol: components/core/blexfer.h. Prints the time taken and the throughput, for the BLE vs Wi-Fi comparison.
"""
import argparse
import asyncio
import hashlib
import struct
import sys
import time
from pathlib import Path

import cbor2
from bleak import BleakClient, BleakScanner

CTRL = "7b1e0011-5a1d-4f3c-9b8e-3c2a1f0e9d01"
DATA = "7b1e0012-5a1d-4f3c-9b8e-3c2a1f0e9d01"
STAT = "7b1e0013-5a1d-4f3c-9b8e-3c2a1f0e9d01"


def plan(cose_path: Path, blobs: Path, delta: bool):
    """(kind, cose bytes, blob bytes) after checking the blob matches what the manifest names."""
    cose = cose_path.read_bytes()
    obj = cbor2.loads(cose)
    m = cbor2.loads((obj.value if isinstance(obj, cbor2.CBORTag) else obj)[2])
    if m[2] not in (1, 2):
        raise SystemExit("BLE OTA carries firmware and model updates (node updates go through the gateway)")
    if delta and 11 not in m:
        raise SystemExit("this release has no delta patch (release.py --delta-from)")
    sha, size = (m[11][4], m[11][3]) if delta else (m[7], m[6])
    blob = (blobs / f"{sha.hex()}.bin").read_bytes()
    if len(blob) != size or hashlib.sha256(blob).digest() != sha:
        raise SystemExit("blob does not match the manifest")
    return m[2], cose, blob


async def send(name: str, kind: int, cose: bytes, blob: bytes, reliable: bool) -> None:
    dev = await BleakScanner.find_device_by_name(name, timeout=10)
    if not dev:
        raise SystemExit(f"{name} not found")
    status = asyncio.Queue()
    async with BleakClient(dev) as client:
        try:
            await client.pair()
        except NotImplementedError:
            pass
        await client.start_notify(STAT, lambda _, data: status.put_nowait(data.decode(errors="replace")))
        chunk = max(20, client.mtu_size - 3 - 4)
        stream = cose + blob
        t0 = time.time()
        await client.write_gatt_char(CTRL, b"B" + struct.pack("<BHI", kind, len(cose), len(blob)), response=True)
        for off in range(0, len(stream), chunk):
            await client.write_gatt_char(DATA, struct.pack("<I", off) + stream[off:off + chunk], response=reliable)
            if not reliable and (off // chunk) % 16 == 15:
                await asyncio.sleep(0.02)  # let the device's flash writes keep up
            while not status.empty():
                msg = status.get_nowait()
                print("device:", msg)
                if msg.startswith(("rejected", "aborted", "failed")):
                    raise SystemExit("update refused by the device")
            print(f"\r{min(off + chunk, len(stream))}/{len(stream)} bytes", end="", flush=True)
        print()
        await client.write_gatt_char(CTRL, b"E", response=True)
        dt = time.time() - t0
        try:
            print("device:", await asyncio.wait_for(status.get(), 30))
        except asyncio.TimeoutError:
            print("no final status (a firmware update reboots the device)")
        print(f"{len(stream)} bytes in {dt:.1f} s = {len(stream) / dt / 1024:.1f} KiB/s (MTU {client.mtu_size})")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("name")
    ap.add_argument("cose", type=Path)
    ap.add_argument("--blobs", type=Path, help="default: <artifacts>/blobs next to the manifest's class folder")
    ap.add_argument("--delta", action="store_true")
    ap.add_argument("--reliable", action="store_true", help="acknowledged writes: slower, for noisy radio")
    a = ap.parse_args()
    blobs = a.blobs or a.cose.resolve().parents[1 if a.cose.parent.name != "candidates" else 2] / "blobs"
    kind, cose, blob = plan(a.cose, blobs, a.delta)
    asyncio.run(send(a.name, kind, cose, blob, a.reliable))
    sys.exit(0)
