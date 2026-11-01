"""Configure a device over BLE. Writes are accepted only during the first minutes after power-on
(CONFIG_APP_BLE_CONFIG_WINDOW_S): power-cycle the device right before running "set" or "cmd".

    python tools/provision.py scan
    python tools/provision.py status vibe-1a2b
    python tools/provision.py identity vibe-1a2b > dev01.pem   (device public key, to enroll on the server)
    python tools/provision.py set vibe-1a2b ssid=MyPhone pass=secret url=https://example.com/fota id=dev01
    python tools/provision.py cmd vibe-1a2b check        (or: reboot, calibrate)

Keys: ssid, pass, url (no trailing slash), id, mode=run|collect. "set" reboots the device afterwards so the new
values take effect (use --no-reboot to skip). "calibrate" re-derives the anomaly threshold from the next ~50 s of
data: run it only while the machine is known to be healthy.
"""
import argparse
import asyncio

from bleak import BleakClient, BleakScanner

STATUS = "7b1e0002-5a1d-4f3c-9b8e-3c2a1f0e9d01"
CONFIG = "7b1e0003-5a1d-4f3c-9b8e-3c2a1f0e9d01"
IDENTITY = "7b1e0004-5a1d-4f3c-9b8e-3c2a1f0e9d01"
KEYS = {"ssid", "pass", "url", "id", "mode"}


async def connect(name: str) -> BleakClient:
    dev = await BleakScanner.find_device_by_name(name, timeout=10)
    if not dev:
        raise SystemExit(f"{name} not found (powered? in range? try: scan)")
    client = BleakClient(dev)
    await client.connect()
    try:
        await client.pair()  # the config characteristic requires an encrypted link
    except NotImplementedError:
        pass  # macOS pairs on demand
    return client


async def write(client: BleakClient, item: str) -> None:
    try:
        await client.write_gatt_char(CONFIG, item.encode(), response=True)
    except Exception as e:  # noqa: BLE001 - bleak raises backend-specific types
        key = item.split("=", 1)[0]
        raise SystemExit(f"device refused {key}: {e}\n(config window closed? power-cycle and retry; value valid?)")


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="action", required=True)
    sub.add_parser("scan")
    sub.add_parser("status").add_argument("name")
    sub.add_parser("identity").add_argument("name")
    s = sub.add_parser("set")
    s.add_argument("name")
    s.add_argument("items", nargs="+", help="key=value")
    s.add_argument("--no-reboot", action="store_true")
    c = sub.add_parser("cmd")
    c.add_argument("name")
    c.add_argument("command", choices=["check", "reboot", "calibrate"])
    a = ap.parse_args()

    if a.action == "scan":
        for d in await BleakScanner.discover(timeout=5):
            if d.name and d.name.startswith("vibe-"):
                print(d.name, d.address)
        return
    if a.action == "set":
        for item in a.items:
            if "=" not in item or item.split("=", 1)[0] not in KEYS:
                raise SystemExit(f"bad item {item!r}: use key=value with key in {sorted(KEYS)}")
    client = await connect(a.name)
    try:
        if a.action == "status":
            print((await client.read_gatt_char(STATUS)).decode())
        elif a.action == "identity":
            print((await client.read_gatt_char(IDENTITY)).decode(), end="")
        elif a.action == "set":
            for item in a.items:
                await write(client, item)
                print("set", item.split("=", 1)[0])
            if not a.no_reboot:
                await write(client, "cmd=reboot")
                print("rebooting")
        else:
            await write(client, f"cmd={a.command}")
            print("sent", a.command)
    finally:
        await client.disconnect()


if __name__ == "__main__":
    asyncio.run(main())
