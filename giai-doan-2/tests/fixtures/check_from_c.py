"""Cross-check what the C code produced (written by test_core into tests/fixtures/out) with the Python
implementations the other side uses: the server's request verification and the smp package (Zephyr's protocol).
Run by firmware/esp32s3/test/host/run.sh right after test_core."""
import sys
from pathlib import Path

import cbor2
import smp.packet as packet

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server/fota"))
from app.reqsig import verify  # noqa: E402

OUT = Path(__file__).resolve().parent / "out"
failures = 0


def check(cond, what):
    global failures
    print(("ok   " if cond else "FAIL ") + what)
    failures += not cond


text = (OUT / "reqsig_from_c.txt").read_text()
pem = text[:text.index("-----END PUBLIC KEY-----") + 24] + "\n"
sigs = [line.split(" ", 3) for line in text.splitlines() if line.startswith("SIG ")]
for _, counter, sig, body in [(s + [""])[:4] for s in sigs]:
    check(verify(pem, "POST", "/api/v1/events", int(counter), body.encode(), sig), f"C signature {counter} verifies")
    check(not verify(pem, "POST", "/api/v1/events", int(counter) + 1, body.encode(), sig),
          f"C signature {counter} does not verify for another counter (replay)")
check(not verify(pem, "POST", "/api/v1/telemetry", int(sigs[0][1]), sigs[0][3].encode() if len(sigs[0]) > 3 else b"",
                 sigs[0][2]), "signature bound to the path")


def decode(path):
    d = packet.decode()
    next(d)
    for line in path.read_bytes().splitlines(keepends=True):
        try:
            d.send(line)
        except StopIteration as e:
            return e.value
    raise AssertionError("incomplete frame")


msg = decode(OUT / "smp_req_upload.bin")
body = cbor2.loads(msg[8:])
check(msg[0] == 0x0A and msg[4:6] == b"\x00\x01" and msg[6] == 7 and msg[7] == 1, "upload header (v1 write image/1)")
check(body["off"] == 0 and body["len"] == 70000 and body["image"] == 0 and body["sha"] == bytes(range(32))
      and len(body["data"]) == 300, "upload body decoded by the smp package")
msg = decode(OUT / "smp_req_test.bin")
body = cbor2.loads(msg[8:])
check(msg[7] == 0 and body == {"hash": bytes(range(32)), "confirm": False}, "image test request")
sys.exit(1 if failures else 0)
