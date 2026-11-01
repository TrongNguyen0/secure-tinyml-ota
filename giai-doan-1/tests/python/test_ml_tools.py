import hashlib
import struct
import sys
from pathlib import Path

import numpy as np
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tools")]
import collect  # noqa: E402
import features  # noqa: E402
import synth  # noqa: E402
from keygen import write_pair  # noqa: E402
from package import Package, pack, unpack  # noqa: E402
from release import firmware_version, manifest_text, release  # noqa: E402
from train import auc, split  # noqa: E402


# ---- features ---------------------------------------------------------------------------------------------------

def test_tone_lands_in_its_band():
    f = 16 * 5 / features.N * features.FS + 1 * features.FS / features.N  # centre of band 5 (bins 81..96)
    t = np.arange(features.N) / features.FS
    w = np.stack([0.5 * np.sin(2 * np.pi * f * t), np.zeros_like(t), np.zeros_like(t)])
    out = features.compute(w)
    bands = out[:features.BANDS]
    assert bands.argmax() == 5
    assert out[features.BANDS] == pytest.approx(0.5 / np.sqrt(2), rel=1e-3)  # rms of a sine
    assert out[features.BANDS + 1] == pytest.approx(1.5, rel=1e-2)          # kurtosis of a sine
    assert features.COUNT == 105


def test_windows_overlap_by_half():
    raw = np.zeros((features.N * 3, 3), np.int16)
    assert len(features.extract(raw)) == (len(raw) - features.N) // features.HOP + 1
    assert features.extract(raw[:100]).shape == (0, features.COUNT)


def test_synthetic_faults_are_louder_at_1x():
    rng = np.random.default_rng(0)
    normal = features.extract(synth.session("normal", 1, 2, rng))
    imbalance = features.extract(synth.session("imbalance", 1, 2, rng))
    assert imbalance[:, features.BANDS].mean() > 2 * normal[:, features.BANDS].mean()  # x-axis rms


# ---- package ----------------------------------------------------------------------------------------------------

def test_package_roundtrip_and_alignment():
    nf = features.COUNT
    p = Package(model=b"M" * 77, mean=np.arange(nf, dtype=np.float32), std=np.ones(nf, np.float32), threshold=2.5,
                golden_x=np.ones((3, nf), np.float32), golden_score=np.array([1, 2, 3], np.float32))
    buf = pack(p)
    q = unpack(buf)
    assert q.model == p.model and q.threshold == 2.5 and q.golden_x.shape == (3, nf)
    assert np.array_equal(q.mean, p.mean) and np.array_equal(q.golden_score, p.golden_score)
    assert buf.index(b"M" * 77) % 16 == 0
    with pytest.raises(ValueError):
        unpack(b"XXXX" + buf[4:])


# ---- collect: serial frame parser -------------------------------------------------------------------------------

def frame(seq, samples):
    data = np.asarray(samples, "<i2").tobytes()
    return b"\xA5\x5A" + struct.pack("<IH", seq, len(samples)) + data + struct.pack("<H", sum(data) & 0xFFFF)


def test_frames_survive_noise_splits_and_corruption():
    good = [frame(i, [[i, -i, 100 + i]] * 4) for i in range(5)]
    bad = bytearray(frame(99, [[1, 2, 3]]))
    bad[9] ^= 0xFF  # corrupt payload -> checksum fails
    stream = b"boot log \xA5 noise\n" + good[0] + good[1] + bytes(bad) + good[2] + b"\xA5\x5A\xff\xff" + good[3] + good[4]
    buf, got = bytearray(), []
    for i in range(0, len(stream), 7):  # arrives in small pieces
        buf += stream[i:i + 7]
        got += collect.parse(buf)
    assert [s for s, _ in got] == [0, 1, 2, 3, 4]
    assert got[3][1].tolist() == [[3, -3, 103]] * 4


# ---- release / signing ------------------------------------------------------------------------------------------

def test_manifest_text_and_signature(tmp_path):
    payload = b"x" * 1000
    text = manifest_text("model", "vibe-s3", 7, "ae-v7", payload, 2, 0.02)
    fields = dict(line.split("=", 1) for line in text.decode().splitlines())
    assert fields["seq"] == "7" and fields["size"] == "1000" and fields["min_fw_seq"] == "2"
    assert fields["sha256"] == hashlib.sha256(payload).hexdigest() and fields["feature_ver"] == "1"
    write_pair(tmp_path / "priv.pem", tmp_path / "pub.pem")
    pkg = pack(Package(b"m" * 64, np.zeros(105, np.float32), np.ones(105, np.float32), 1.0,
                       np.zeros((2, 105), np.float32), np.zeros(2, np.float32)))
    out = tmp_path / "artifacts"
    release("model", pkg, 3, "v3", "vibe-s3", (tmp_path / "priv.pem").read_bytes(), out)
    text = (out / "vibe-s3/model.txt").read_bytes()
    sig = (out / "vibe-s3/model.sig").read_bytes()
    pub = serialization.load_pem_public_key((tmp_path / "pub.pem").read_bytes())
    pub.verify(sig, text, ec.ECDSA(hashes.SHA256()))  # raises if wrong
    with pytest.raises(InvalidSignature):
        pub.verify(sig, text.replace(b"seq=3", b"seq=4"), ec.ECDSA(hashes.SHA256()))
    assert (out / f"blobs/{hashlib.sha256(pkg).hexdigest()}.bin").read_bytes() == pkg


def fake_image(version: str) -> bytes:
    img = bytearray(256)
    img[0] = 0xE9
    struct.pack_into("<I", img, 32, 0xABCD5432)
    img[48:48 + len(version)] = version.encode()
    return bytes(img)


def test_release_guards(tmp_path):
    write_pair(tmp_path / "priv.pem", tmp_path / "pub.pem")
    priv = (tmp_path / "priv.pem").read_bytes()
    assert firmware_version(fake_image("4")) == "4"
    release("firmware", fake_image("4"), 4, "0.4", "vibe-s3", priv, tmp_path / "a")
    with pytest.raises(ValueError, match="rolled back"):
        release("firmware", fake_image("4"), 5, "0.5", "vibe-s3", priv, tmp_path / "a")
    with pytest.raises(ValueError):
        release("firmware", b"not an image" * 10, 1, "x", "vibe-s3", priv, tmp_path / "a")
    with pytest.raises(ValueError):
        release("firmware", fake_image("1"), 1, "bad version!", "vibe-s3", priv, tmp_path / "a")
    with pytest.raises(ValueError, match="features"):
        bad = pack(Package(b"m", np.zeros(10, np.float32), np.ones(10, np.float32), 1.0,
                           np.zeros((1, 10), np.float32), np.zeros(1, np.float32)))
        release("model", bad, 1, "x", "vibe-s3", priv, tmp_path / "a")


def test_real_firmware_image_version():
    image = ROOT / "firmware/esp32s3/build/secure_tinyml_ota.bin"
    if not image.exists():
        pytest.skip("firmware not built")
    assert firmware_version(image.read_bytes()) == (ROOT / "firmware/esp32s3/version.txt").read_text().strip()


def test_keygen_refuses_nothing_but_writes_pair(tmp_path):
    write_pair(tmp_path / "k/priv.pem", tmp_path / "pub.pem")
    key = serialization.load_pem_private_key((tmp_path / "k/priv.pem").read_bytes(), None)
    assert key.curve.name == "secp256r1"


# ---- training helpers -------------------------------------------------------------------------------------------

def test_auc():
    assert auc(np.array([0, 0, 1, 1]), np.array([0.1, 0.2, 0.8, 0.9])) == 1.0
    assert auc(np.array([0, 0, 1, 1]), np.array([0.9, 0.8, 0.2, 0.1])) == 0.0
    assert auc(np.array([0, 1, 0, 1]), np.array([0.5, 0.5, 0.5, 0.5])) == 0.5


def test_split_is_by_session_and_keeps_faults_out_of_training():
    sessions = [(f"n{i}", "normal", None) for i in range(10)] + [("f0", "loose", None), ("f1", "imbalance", None)]
    train, val, test = split(sessions, 0)
    ids = [s[0] for s in train + val + test]
    assert len(ids) == len(set(ids)) == 12
    assert all(s[1] == "normal" for s in train + val)
    assert {"f0", "f1"} <= {s[0] for s in test}
