"""Train the vibration autoencoder, quantise it to int8 and build the signed-ready model package.

    python ml/train.py --data ml/data --out ml/out

Data: one <session>.npy (int16 counts, shape (n, 3)) + <session>.json ({"state": "normal"|..., "speed": ...}) per
recording, from ml/collect.py or ml/synth.py. Splits are BY SESSION: overlapping windows of one recording never end up
in both training and test data.

Outputs in --out: model.pkg (goes to tools/release.py), model.tflite, metrics.json.
"""
import argparse
import json
import os
from pathlib import Path

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

import numpy as np  # noqa: E402
import tensorflow as tf  # noqa: E402

import features  # noqa: E402
from package import Package, pack  # noqa: E402

GOLDEN = 8          # self-test vectors shipped with the model
STD_FLOOR = 1e-3    # features that never vary would divide by ~0


def load_sessions(data: Path):
    sessions = []
    for meta_path in sorted(data.glob("*.json")):
        raw = np.load(meta_path.with_suffix(".npy"))
        meta = json.loads(meta_path.read_text())
        sessions.append((meta_path.stem, meta["state"], features.extract(raw)))
    if not any(s[1] == "normal" for s in sessions):
        raise SystemExit(f"no normal sessions in {data}")
    return sessions


def split(sessions, seed):
    rng = np.random.default_rng(seed)
    normal = [s for s in sessions if s[1] == "normal"]
    rng.shuffle(normal)
    n_val = max(1, round(0.2 * len(normal)))
    n_test = max(1, round(0.2 * len(normal)))
    if len(normal) < n_val + n_test + 1:
        raise SystemExit("need at least 3 normal sessions (train/val/test)")
    test = normal[:n_test] + [s for s in sessions if s[1] != "normal"]
    return normal[n_val + n_test:], normal[n_test:n_test + n_val], test


def build_model(n: int) -> tf.keras.Model:
    return tf.keras.Sequential([
        tf.keras.Input((n,)),
        tf.keras.layers.Dense(48, activation="relu"),
        tf.keras.layers.Dense(12, activation="relu"),
        tf.keras.layers.Dense(48, activation="relu"),
        tf.keras.layers.Dense(n),
    ])


def to_int8_tflite(model, rep: np.ndarray) -> bytes:
    conv = tf.lite.TFLiteConverter.from_keras_model(model)
    conv.optimizations = [tf.lite.Optimize.DEFAULT]
    conv.representative_dataset = lambda: ([r[None].astype(np.float32)] for r in rep[:500])
    conv.target_spec.supported_ops = [tf.lite.OpsSet.TFLITE_BUILTINS_INT8]
    conv.inference_input_type = tf.int8
    conv.inference_output_type = tf.int8
    return conv.convert()


def _round_half_away(v):
    return np.sign(v) * np.floor(np.abs(v) + 0.5)  # C lroundf, what the firmware uses


def int8_scores(tflite: bytes, xn: np.ndarray) -> np.ndarray:
    """Anomaly score = MSE between the normalised input and its reconstruction, computed exactly like the
    firmware: quantise input, run int8 model with reference kernels, dequantise output."""
    it = tf.lite.Interpreter(model_content=tflite,
                             experimental_op_resolver_type=tf.lite.experimental.OpResolverType.BUILTIN_REF)
    it.allocate_tensors()
    inp, out = it.get_input_details()[0], it.get_output_details()[0]
    (s_in, z_in), (s_out, z_out) = inp["quantization"], out["quantization"]
    scores = np.empty(len(xn), np.float32)
    for i, row in enumerate(xn.astype(np.float32)):
        q = np.clip(_round_half_away(row / np.float32(s_in)) + z_in, -128, 127).astype(np.int8)
        it.set_tensor(inp["index"], q[None])
        it.invoke()
        y = (it.get_tensor(out["index"])[0].astype(np.float32) - np.float32(z_out)) * np.float32(s_out)
        scores[i] = np.mean(np.square(y - row, dtype=np.float32), dtype=np.float32)
    return scores


def auc(y: np.ndarray, s: np.ndarray) -> float:
    """ROC-AUC via the rank statistic (no sklearn). Tied scores share their average rank (int8 models tie often)."""
    _, inv, counts = np.unique(s, return_inverse=True, return_counts=True)
    end = np.cumsum(counts)
    ranks = ((end - counts + 1 + end) / 2)[inv]
    pos, neg = y.sum(), len(y) - y.sum()
    return float((ranks[y == 1].sum() - pos * (pos + 1) / 2) / (pos * neg)) if pos and neg else float("nan")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=Path("ml/data"))
    ap.add_argument("--out", type=Path, default=Path("ml/out"))
    ap.add_argument("--epochs", type=int, default=80)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--threshold-quantile", type=float, default=0.995)
    ap.add_argument("--threshold-margin", type=float, default=1.5)
    a = ap.parse_args()

    tf.keras.utils.set_random_seed(a.seed)
    train, val, test = split(load_sessions(a.data), a.seed)
    x_train = np.concatenate([s[2] for s in train])
    x_val = np.concatenate([s[2] for s in val])
    mean = x_train.mean(axis=0)
    std = np.maximum(x_train.std(axis=0), STD_FLOOR)
    norm = lambda x: ((x - mean) / std).astype(np.float32)  # noqa: E731

    model = build_model(features.COUNT)
    model.compile(optimizer=tf.keras.optimizers.Adam(1e-3), loss="mse")
    model.fit(norm(x_train), norm(x_train), validation_data=(norm(x_val), norm(x_val)), epochs=a.epochs,
              batch_size=64, verbose=0,
              callbacks=[tf.keras.callbacks.EarlyStopping(patience=10, restore_best_weights=True)])

    tflite = to_int8_tflite(model, norm(x_train))
    val_scores = int8_scores(tflite, norm(x_val))
    threshold = float(np.quantile(val_scores, a.threshold_quantile) * a.threshold_margin)

    y, s, per_state = [], [], {}
    for sid, state, x in test:
        sc = int8_scores(tflite, norm(x))
        y += [state != "normal"] * len(sc)
        s += list(sc)
        st = per_state.setdefault(state, {"windows": 0, "flagged": 0})
        st["windows"] += len(sc)
        st["flagged"] += int((sc > threshold).sum())
    y, s = np.array(y, int), np.array(s)
    pred = s > threshold
    tp, fp, fn = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum()), int((~pred & (y == 1)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    # Golden vectors: half normal, half anomalous, so the self-test covers both sides of the threshold.
    rng = np.random.default_rng(a.seed)
    x_test_normal = np.concatenate([x for _, st, x in test if st == "normal"])
    x_test_fault = np.concatenate([x for _, st, x in test if st != "normal"] or [x_test_normal])
    golden_x = np.concatenate([x_val[rng.choice(len(x_val), GOLDEN // 2, replace=False)],
                               x_test_fault[rng.choice(len(x_test_fault), GOLDEN // 2, replace=False)]])
    golden_score = int8_scores(tflite, norm(golden_x))

    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "model.tflite").write_bytes(tflite)
    (a.out / "model.pkg").write_bytes(pack(Package(tflite, mean.astype(np.float32), std.astype(np.float32),
                                                   threshold, golden_x.astype(np.float32), golden_score)))
    metrics = {
        "feature_version": features.VERSION,
        "sessions": {"train": [s[0] for s in train], "val": [s[0] for s in val], "test": [s[0] for s in test]},
        "windows": {"train": len(x_train), "val": len(x_val), "test": len(y)},
        "threshold": threshold, "precision": precision, "recall": recall, "f1": f1, "roc_auc": auc(y, s),
        "per_state": per_state, "model_bytes": len(tflite),
    }
    (a.out / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(json.dumps({k: metrics[k] for k in ("f1", "roc_auc", "precision", "recall", "threshold", "model_bytes")},
                     indent=2))


if __name__ == "__main__":
    main()
