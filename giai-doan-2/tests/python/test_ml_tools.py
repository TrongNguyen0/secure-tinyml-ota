import hashlib
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import cbor2
import numpy as np
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools")]
import collect  # noqa: E402
import energy  # noqa: E402
import features  # noqa: E402
import synth  # noqa: E402
from ble_update import plan  # noqa: E402
from cose import sign1, verify1  # noqa: E402
from keygen import write_pair  # noqa: E402
from package import Package, pack, unpack  # noqa: E402
from release import app_desc, describe, mcuboot_build, release  # noqa: E402
from train import auc, split  # noqa: E402

HAVE_DOCKER = shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def fake_pkg(nf=features.COUNT, classes=("imbalance", "loose")) -> Package:
    rng = np.random.default_rng(0)
    return Package(model=b"M" * 77, mean=rng.normal(size=nf).astype(np.float32), std=np.ones(nf, np.float32),
                   threshold=2.5, golden_x=np.ones((3, nf), np.float32), golden_score=np.array([1, 2, 3], np.float32),
                   classifier=b"C" * 50 if classes else b"", labels=list(classes),
                   golden_class=np.array([0, 1, 1], np.float32) if classes else np.zeros(0, np.float32))


@pytest.fixture
def keys(tmp_path):
    write_pair(tmp_path / "priv.pem", tmp_path / "pub.pem")
    return (tmp_path / "priv.pem").read_bytes(), serialization.load_pem_public_key((tmp_path / "pub.pem").read_bytes())


# ---- features --------------------------------------------------------------------------------------------------

def test_tone_lands_in_its_band():
    f = 16 * 5 / features.N * features.FS + features.FS / features.N  # centre of band 5
    t = np.arange(features.N) / features.FS
    out = features.compute(np.stack([0.5 * np.sin(2 * np.pi * f * t), np.zeros_like(t), np.zeros_like(t)]))
    assert out[:features.BANDS].argmax() == 5
    assert out[features.BANDS] == pytest.approx(0.5 / np.sqrt(2), rel=1e-3)
    assert out[features.BANDS + 1] == pytest.approx(1.5, rel=1e-2)


def test_synthetic_faults_are_louder_at_1x():
    rng = np.random.default_rng(0)
    normal = features.extract(synth.session("normal", 1, 2, rng))
    imbalance = features.extract(synth.session("imbalance", 1, 2, rng))
    assert imbalance[:, features.BANDS].mean() > 2 * normal[:, features.BANDS].mean()


# ---- package v2 ------------------------------------------------------------------------------------------------

def test_package_v2_roundtrip_and_alignment():
    p = fake_pkg()
    buf = pack(p)
    q = unpack(buf)
    assert q.model == p.model and q.classifier == p.classifier and q.labels == ["imbalance", "loose"]
    assert np.array_equal(q.golden_class, p.golden_class) and q.threshold == 2.5
    assert buf.index(b"M" * 77) % 16 == 0 and buf.index(b"C" * 50) % 16 == 0
    plain = unpack(pack(fake_pkg(classes=())))
    assert plain.labels == [] and plain.classifier == b""
    with pytest.raises(ValueError):
        pack(Package(b"m", p.mean, p.std, 1.0, p.golden_x, p.golden_score, labels=["a", "b"]))  # no classifier
    with pytest.raises(ValueError):
        unpack(b"XXXX" + buf[4:])


# ---- collect ---------------------------------------------------------------------------------------------------

def frame(seq, samples):
    data = np.asarray(samples, "<i2").tobytes()
    return b"\xA5\x5A" + struct.pack("<IH", seq, len(samples)) + data + struct.pack("<H", sum(data) & 0xFFFF)


def test_frames_survive_noise_splits_and_corruption():
    good = [frame(i, [[i, -i, 100 + i]] * 4) for i in range(5)]
    bad = bytearray(frame(99, [[1, 2, 3]]))
    bad[9] ^= 0xFF
    stream = b"boot log \xA5 noise\n" + good[0] + good[1] + bytes(bad) + good[2] + b"\xA5\x5A\xff\xff" + good[3] + good[4]
    buf, got = bytearray(), []
    for i in range(0, len(stream), 7):
        buf += stream[i:i + 7]
        got += collect.parse(buf)
    assert [s for s, _ in got] == [0, 1, 2, 3, 4]


# ---- COSE ------------------------------------------------------------------------------------------------------

def test_cose_sign1_roundtrip_and_tamper(keys):
    priv_pem, pub = keys
    key = serialization.load_pem_private_key(priv_pem, None)
    env = sign1(b"payload", key)
    assert cbor2.loads(env).tag == 18 and verify1(env, pub) == b"payload"
    bad = bytearray(env)
    bad[bad.index(b"payload")] ^= 1
    with pytest.raises(InvalidSignature):
        verify1(bytes(bad), pub)
    with pytest.raises(InvalidSignature):
        verify1(sign1(b"payload", ec.generate_private_key(ec.SECP256R1())), pub)
    with pytest.raises(ValueError):
        verify1(cbor2.dumps(cbor2.CBORTag(18, [cbor2.dumps({1: -35}), {}, b"p", bytes(64)])), pub)


# ---- release ---------------------------------------------------------------------------------------------------

def fake_esp_image(version: str, secure_version=0) -> bytes:
    img = bytearray(256)
    img[0] = 0xE9
    struct.pack_into("<II", img, 32, 0xABCD5432, secure_version)
    img[48:48 + len(version)] = version.encode()
    return bytes(img)


def fake_mcuboot_image(build: int) -> bytes:
    img = bytearray(64)
    struct.pack_into("<IIHHIIBBHI", img, 0, 0x96F3B83D, 0, 32, 0, 32, 0, 0, 0, 0, build)
    return bytes(img)


def test_release_model_manifest(keys, tmp_path):
    priv, pub = keys
    pkg = pack(fake_pkg())
    path = release("model", pkg, 3, "v3", "vibe-s3", priv, tmp_path, min_fw_seq=2, max_err=0.02)
    m = cbor2.loads(verify1(path.read_bytes(), pub))
    assert m[1] == 2 and m[2] == 2 and m[3] == "vibe-s3" and m[4] == 3 and m[6] == len(pkg)
    assert m[7] == hashlib.sha256(pkg).digest() and m[8] == 2 and m[9] == features.VERSION and m[10] == 20000
    assert (tmp_path / f"blobs/{hashlib.sha256(pkg).hexdigest()}.bin").read_bytes() == pkg
    cand = release("model", pkg, 4, "v4", "vibe-s3", priv, tmp_path, candidate=True)
    assert cand == tmp_path / "vibe-s3/candidates/model-4.cose"
    assert describe(cand.read_bytes())["seq"] == 4


def test_release_firmware_and_node_guards(keys, tmp_path):
    priv, pub = keys
    path = release("firmware", fake_esp_image("4", secure_version=2), 4, "0.4", "vibe-s3", priv, tmp_path)
    assert cbor2.loads(verify1(path.read_bytes(), pub))[12] == 2  # secure_version read from the image
    with pytest.raises(ValueError, match="rolled back"):
        release("firmware", fake_esp_image("4"), 5, "0.5", "vibe-s3", priv, tmp_path)
    with pytest.raises(ValueError):
        release("firmware", b"not an image" * 10, 1, "x", "vibe-s3", priv, tmp_path)
    assert mcuboot_build(fake_mcuboot_image(7)) == 7
    release("node", fake_mcuboot_image(7), 7, "n7", "stm32-l476", priv, tmp_path)
    with pytest.raises(ValueError, match="build number"):
        release("node", fake_mcuboot_image(7), 8, "n8", "stm32-l476", priv, tmp_path)
    with pytest.raises(ValueError):
        release("model", pack(fake_pkg(nf=10, classes=())), 1, "x", "vibe-s3", priv, tmp_path)


@pytest.mark.parametrize("build", ["build", "build-secure"])
def test_real_firmware_images(build):
    image = ROOT / f"firmware/esp32s3/{build}/secure_tinyml_ota.bin"
    if not image.exists():
        pytest.skip(f"{build} not built")
    version, secure_version = app_desc(image.read_bytes())
    assert version == (ROOT / "firmware/esp32s3/version.txt").read_text().strip()
    assert secure_version == (1 if build == "build-secure" else 0)  # sdkconfig.secure: SECURE_VERSION=1


@pytest.mark.skipif(not HAVE_DOCKER, reason="detools runs in Docker on Windows")
def test_release_with_delta(keys, tmp_path):
    priv, pub = keys
    old = pack(fake_pkg())
    p = fake_pkg()
    p.threshold = 3.0
    new = pack(p)
    path = release("model", new, 2, "v2", "vibe-s3", priv, tmp_path, delta_from=old)
    d = cbor2.loads(verify1(path.read_bytes(), pub))[11]
    patch = (tmp_path / f"blobs/{d[4].hex()}.bin").read_bytes()
    assert d[1] == hashlib.sha256(old).digest() and d[2] == len(old) and d[3] == len(patch) < len(new)


# ---- energy and BLE tools ---------------------------------------------------------------------------------------

def test_energy_integration():
    rows = [(t * 2000, 5000, 100_000 if 100 <= t < 600 else 20_000, int(100 <= t < 600)) for t in range(1000)]
    (start, dur, mj, mw, peak), = energy.intervals(rows)
    assert start == pytest.approx(0.2) and dur == pytest.approx(1.0, abs=0.003)
    assert mw == pytest.approx(500, rel=0.01) and mj == pytest.approx(499, rel=0.01) and peak == 100
    assert list(energy.parse(["# header", "1,2,3,1", "torn,", "4,5,6"])) == [(1, 2, 3, 1)]


def test_ble_update_plan(keys, tmp_path):
    priv, _ = keys
    pkg = pack(fake_pkg())
    path = release("model", pkg, 3, "v3", "vibe-s3", priv, tmp_path)
    kind, cose, blob = plan(path, tmp_path / "blobs", delta=False)
    assert kind == 2 and blob == pkg and cose == path.read_bytes()
    with pytest.raises(SystemExit):
        plan(path, tmp_path / "blobs", delta=True)  # no patch in this release
    (tmp_path / f"blobs/{hashlib.sha256(pkg).hexdigest()}.bin").write_bytes(pkg[:-1] + b"x")
    with pytest.raises(SystemExit):
        plan(path, tmp_path / "blobs", delta=False)


# ---- training helpers -------------------------------------------------------------------------------------------

def test_auc_with_ties():
    assert auc(np.array([0, 0, 1, 1]), np.array([0.1, 0.2, 0.8, 0.9])) == 1.0
    assert auc(np.array([0, 1, 0, 1]), np.array([0.5, 0.5, 0.5, 0.5])) == 0.5


def test_split_per_state_by_session():
    sessions = ([(f"n{i}", "normal", None) for i in range(10)] + [(f"i{i}", "imbalance", None) for i in range(5)]
                + [(f"l{i}", "loose", None) for i in range(5)])
    train, val, test = split(sessions, 0)
    ids = [s[0] for s in train + val + test]
    assert len(ids) == len(set(ids)) == 20
    for state in ("normal", "imbalance", "loose"):  # every state is represented in test and training
        assert any(s[1] == state for s in test) and any(s[1] == state for s in train)
