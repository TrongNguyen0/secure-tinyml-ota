"""Delta patches with detools (sequential, bsdiff + heatshrink 8/7): the format components/detools applies on the
device while streaming. detools has no Windows wheels; without it the patch is made in the host-test Docker image.

    python tools/delta.py old.bin new.bin patch.bin
"""
import io
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

IMAGE = "sto-host2"  # firmware/esp32s3/test/host/Dockerfile of this phase (has detools)
DOCKERFILE = Path(__file__).resolve().parent.parent / "firmware/esp32s3/test/host"
_SNIPPET = ("import detools,sys;detools.create_patch(open('/w/old','rb'),open('/w/new','rb'),open('/w/patch','wb'),"
            "compression='heatshrink',patch_type='sequential',use_mmap=False)")


def create_patch(old: bytes, new: bytes) -> bytes:
    try:
        import detools
    except ImportError:
        return _in_docker(old, new)
    out = io.BytesIO()
    detools.create_patch(io.BytesIO(old), io.BytesIO(new), out, compression="heatshrink", patch_type="sequential",
                         use_mmap=False)
    return out.getvalue()


def _in_docker(old: bytes, new: bytes) -> bytes:
    if not shutil.which("docker"):
        raise ValueError("delta patches need the `detools` package (Linux/WSL) or Docker")
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        subprocess.run(["docker", "build", "-q", "-t", IMAGE, str(DOCKERFILE)], check=True, capture_output=True)
    with tempfile.TemporaryDirectory() as d:
        Path(d, "old").write_bytes(old)
        Path(d, "new").write_bytes(new)
        subprocess.run(["docker", "run", "--rm", "-v", f"{Path(d).resolve()}:/w", IMAGE, "python3", "-c", _SNIPPET],
                       check=True, capture_output=True, env={**__import__("os").environ, "MSYS_NO_PATHCONV": "1"})
        return Path(d, "patch").read_bytes()


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    patch = create_patch(Path(sys.argv[1]).read_bytes(), Path(sys.argv[2]).read_bytes())
    Path(sys.argv[3]).write_bytes(patch)
    print(f"{len(patch)} bytes ({len(patch) / Path(sys.argv[2]).stat().st_size:.1%} of the new image)")
