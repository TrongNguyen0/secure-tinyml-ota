"""Copy released artifacts to the Pi over SSH (use the Tailscale address). There is no upload API on the server.

    python tools/publish.py pi@100.x.y.z
    python tools/publish.py pi@100.x.y.z --remote /srv/pi-server/projects/fota/artifacts

Blobs go first, manifests last, so a device never sees a manifest whose blob is missing. Each manifest + signature
is uploaded under temporary names and renamed into place; a device polling in the instant between the two renames
gets a signature mismatch, reports "bad_signature" and simply retries at its next check.
"""
import argparse
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*cmd: str) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("host", help="user@host of the Pi")
    ap.add_argument("--src", type=Path, default=ROOT / "dist/artifacts")
    ap.add_argument("--remote", default="/srv/pi-server/projects/fota/artifacts")
    a = ap.parse_args()

    blobs = sorted((a.src / "blobs").glob("*.bin"))
    manifests = sorted(a.src.glob("*/*.txt"))
    if not manifests:
        sys.exit(f"nothing to publish in {a.src} (run tools/release.py first)")
    remote = shlex.quote(a.remote)
    classes = sorted({m.parent.name for m in manifests})
    run("ssh", a.host, f"mkdir -p {remote}/blobs " + " ".join(f"{remote}/{shlex.quote(c)}" for c in classes))
    if blobs:
        run("scp", *map(str, blobs), f"{a.host}:{a.remote}/blobs/")
    for m in manifests:
        sig = m.with_suffix(".sig")
        dest = f"{a.remote}/{m.parent.name}/{m.stem}"
        run("scp", str(sig), f"{a.host}:{dest}.sig.new")
        run("scp", str(m), f"{a.host}:{dest}.txt.new")
        q = shlex.quote(dest)
        run("ssh", a.host, f"mv {q}.sig.new {q}.sig && mv {q}.txt.new {q}.txt")
    print("published:", ", ".join(f"{m.parent.name}/{m.stem}" for m in manifests))


if __name__ == "__main__":
    main()
