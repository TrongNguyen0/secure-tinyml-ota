"""Copy released artifacts to the Pi over SSH (use the Tailscale address). There is no upload API on the server.

    python tools/publish.py pi@100.x.y.z
    python tools/publish.py pi@100.x.y.z --remote /srv/pi-server/projects/fota/artifacts

Blobs go first, manifests last, so a device never sees a manifest whose blob is missing. Each .cose file holds
manifest and signature together and is uploaded under a temporary name, then renamed into place (atomic).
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
    manifests = sorted(a.src.glob("*/*.cose")) + sorted(a.src.glob("*/candidates/*.cose"))
    if not manifests:
        sys.exit(f"nothing to publish in {a.src} (run tools/release.py first)")
    remote = shlex.quote(a.remote)
    dirs = sorted({str(m.parent.relative_to(a.src)).replace("\\", "/") for m in manifests})
    run("ssh", a.host, f"mkdir -p {remote}/blobs " + " ".join(f"{remote}/{shlex.quote(d)}" for d in dirs))
    if blobs:
        run("scp", *map(str, blobs), f"{a.host}:{a.remote}/blobs/")
    for m in manifests:
        rel = str(m.relative_to(a.src)).replace("\\", "/")
        run("scp", str(m), f"{a.host}:{a.remote}/{rel}.new")
        q = shlex.quote(f"{a.remote}/{rel}")
        run("ssh", a.host, f"mv {q}.new {q}")
    print("published:", ", ".join(str(m.relative_to(a.src)) for m in manifests))


if __name__ == "__main__":
    main()
