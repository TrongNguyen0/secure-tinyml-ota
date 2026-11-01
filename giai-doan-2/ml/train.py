"""Train the anomaly autoencoder and the fault classifier, quantise both to int8, build the model package.

    python ml/train.py --data ml/data --out ml/out

Data: one <session>.npy (int16 counts, shape (n, 3)) + <session>.json ({"state": "normal"|<fault>, ...}) per
recording, from ml/collect.py or ml/synth.py. Splits are BY SESSION and per state: overlapping windows of one
recording never end up in both training and test data.

  autoencoder   trained on normal training sessions only: decides normal vs anomalous, including unseen faults
  classifier    trained on the fault sessions only (labels = fault states): names the fault of a window the
                autoencoder flagged; the device reports "unknown" below CONFIDENCE (a fault it was not trained on)

Outputs in --out: model.pkg (goes to tools/release.py), ae.tflite, clf.tflite, metrics.json.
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
MARGIN = 0.25       # golden vectors need a clear classifier decision (probability gap) to be reproducible
CONFIDENCE = 0.6    # below this the device labels a flagged window "unknown" (same constant in firmware/model.c)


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
    """Per state: 20 % of sessions to validation, 20 % to test (at least one each when possible), rest to training.
    Faults go to training too (for the classifier); the autoencoder only ever sees normal training sessions."""
    rng = np.random.default_rng(seed)
    train, val, test = [], [], []
    for state in sorted({s[1] for s in sessions}):
        group = [s for s in sessions if s[1] == state]
        rng.shuffle(group)
        n_test = max(1, round(0.2 * len(group)))
        n_val = max(1, round(0.2 * len(group))) if len(group) > 2 else 0
        if state == "normal" and len(group) < 3:
            raise SystemExit("need at least 3 normal sessions (train/val/test)")
        test += group[:n_test]
        val += group[n_test:n_test + n_val]
        train += group[n_test + n_val:]
    return train, val, test


def autoencoder(n: int) -> tf.keras.Model:
    return tf.keras.Sequential([
        tf.keras.Input((n,)),
        tf.keras.layers.Dense(48, activation="relu"),
        tf.keras.layers.Dense(12, activation="relu"),
        tf.keras.layers.Dense(48, activation="relu"),
        tf.keras.layers.Dense(n),
    ])


def classifier(n: int, classes: int) -> tf.keras.Model:
    return tf.keras.Sequential([
        tf.keras.Input((n,)),
        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dense(classes, activation="softmax"),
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


def int8_outputs(tflite: bytes, xn: np.ndarray) -> np.ndarray:
    """Dequantised outputs of an int8 model, run exactly like the firmware (reference kernels)."""
    it = tf.lite.Interpreter(model_content=tflite,
                             experimental_op_resolver_type=tf.lite.experimental.OpResolverType.BUILTIN_REF)
    it.allocate_tensors()
    inp, out = it.get_input_details()[0], it.get_output_details()[0]
    (s_in, z_in), (s_out, z_out) = inp["quantization"], out["quantization"]
    ys = np.empty((len(xn), out["shape"][1]), np.float32)
    for i, row in enumerate(xn.astype(np.float32)):
        q = np.clip(_round_half_away(row / np.float32(s_in)) + z_in, -128, 127).astype(np.int8)
        it.set_tensor(inp["index"], q[None])
        it.invoke()
        ys[i] = (it.get_tensor(out["index"])[0].astype(np.float32) - np.float32(z_out)) * np.float32(s_out)
    return ys


def int8_scores(tflite: bytes, xn: np.ndarray) -> np.ndarray:
    """Anomaly score = MSE between the normalised input and its reconstruction."""
    y = int8_outputs(tflite, xn)
    return np.mean(np.square(y - xn.astype(np.float32), dtype=np.float32), axis=1, dtype=np.float32)


def auc(y: np.ndarray, s: np.ndarray) -> float:
    """ROC-AUC via the rank statistic (no sklearn). Tied scores share their average rank (int8 models tie often)."""
    _, inv, counts = np.unique(s, return_inverse=True, return_counts=True)
    end = np.cumsum(counts)
    ranks = ((end - counts + 1 + end) / 2)[inv]
    pos, neg = y.sum(), len(y) - y.sum()
    return float((ranks[y == 1].sum() - pos * (pos + 1) / 2) / (pos * neg)) if pos and neg else float("nan")


def stack(sessions, states=None):
    xs = [(x, s) for _, s, x in sessions if states is None or s in states]
    if not xs:
        return np.empty((0, features.COUNT), np.float32), []
    return np.concatenate([x for x, _ in xs]), sum(([s] * len(x) for x, s in xs), [])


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
    labels = sorted({s[1] for s in train + val + test} - {"normal"})
    if len(labels) < 2:
        raise SystemExit("the fault classifier needs sessions of at least two fault states")
    x_train_n, _ = stack(train, {"normal"})
    x_val_n, _ = stack(val, {"normal"})
    mean = x_train_n.mean(axis=0)
    std = np.maximum(x_train_n.std(axis=0), STD_FLOOR)
    norm = lambda x: ((x - mean) / std).astype(np.float32)  # noqa: E731
    stop = [tf.keras.callbacks.EarlyStopping(patience=10, restore_best_weights=True)]

    ae = autoencoder(features.COUNT)
    ae.compile(optimizer=tf.keras.optimizers.Adam(1e-3), loss="mse")
    ae.fit(norm(x_train_n), norm(x_train_n), validation_data=(norm(x_val_n), norm(x_val_n)), epochs=a.epochs,
           batch_size=64, verbose=0, callbacks=stop)
    ae_tfl = to_int8_tflite(ae, norm(x_train_n))
    threshold = float(np.quantile(int8_scores(ae_tfl, norm(x_val_n)), a.threshold_quantile) * a.threshold_margin)

    x_tr, y_tr = stack(train, set(labels))
    x_va, y_va = stack(val, set(labels))
    idx = {name: i for i, name in enumerate(labels)}
    clf = classifier(features.COUNT, len(labels))
    clf.compile(optimizer=tf.keras.optimizers.Adam(1e-3), loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    y_tr_i = np.array([idx[s] for s in y_tr])
    weights = {i: len(y_tr_i) / (len(labels) * max(1, int((y_tr_i == i).sum()))) for i in range(len(labels))}
    clf.fit(norm(x_tr), y_tr_i, validation_data=(norm(x_va), np.array([idx[s] for s in y_va])) if len(x_va) else None,
            epochs=a.epochs, batch_size=64, verbose=0, callbacks=stop if len(x_va) else [],
            class_weight=weights)  # faults may be recorded unevenly
    clf_tfl = to_int8_tflite(clf, norm(x_tr))

    # Evaluation on held-out sessions.
    x_te, y_te = stack(test)
    scores = int8_scores(ae_tfl, norm(x_te))
    is_fault = np.array([s != "normal" for s in y_te], int)
    pred = scores > threshold
    tp, fp, fn = (int((pred & (is_fault == 1)).sum()), int((pred & (is_fault == 0)).sum()),
                  int((~pred & (is_fault == 1)).sum()))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    probs = int8_outputs(clf_tfl, norm(x_te))
    cls = probs.argmax(axis=1)
    named = np.where(probs.max(axis=1) >= CONFIDENCE, cls, -1)  # -1 = "unknown", as the device reports it
    truth = np.array([idx.get(s, -2) for s in y_te])  # -2 = normal
    fault = truth >= 0
    confusion = [[int(((truth == i) & (named == j)).sum()) for j in [*range(len(labels)), -1]]
                 for i in range(len(labels))]  # columns: labels..., unknown
    per_state = {state: {"windows": int(sum(1 for s in y_te if s == state)),
                         "flagged": int(sum(p for p, s in zip(pred, y_te) if s == state)),
                         "named_correctly": int(sum(1 for p, n, t, s in zip(pred, named, truth, y_te)
                                                    if s == state and (p and n == t if t >= 0 else not p)))}
                 for state in sorted(set(y_te))}

    # Golden vectors: half normal, half faults, all with a clear classifier decision.
    rng = np.random.default_rng(a.seed)
    top2 = np.sort(probs, axis=1)[:, -2:]
    clear = (top2[:, 1] - top2[:, 0]) > MARGIN  # argmax must survive small rounding differences on the chip
    normal_idx = np.flatnonzero(clear & ~fault)
    fault_idx = np.flatnonzero(clear & fault)
    if len(normal_idx) < GOLDEN // 2 or len(fault_idx) < GOLDEN // 2:
        raise SystemExit("not enough clearly classified test windows for golden vectors (more data needed)")
    pick = np.concatenate([rng.choice(normal_idx, GOLDEN // 2, replace=False),
                           rng.choice(fault_idx, GOLDEN // 2, replace=False)])
    golden_x = x_te[pick].astype(np.float32)

    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "ae.tflite").write_bytes(ae_tfl)
    (a.out / "clf.tflite").write_bytes(clf_tfl)
    (a.out / "model.pkg").write_bytes(pack(Package(
        ae_tfl, mean.astype(np.float32), std.astype(np.float32), threshold, golden_x, scores[pick],
        classifier=clf_tfl, labels=labels, golden_class=cls[pick].astype(np.float32))))
    metrics = {
        "feature_version": features.VERSION, "labels": labels,
        "sessions": {"train": [s[0] for s in train], "val": [s[0] for s in val], "test": [s[0] for s in test]},
        "windows": {"train_normal": len(x_train_n), "train_all": len(x_tr), "test": len(x_te)},
        "threshold": threshold, "precision": precision, "recall": recall, "f1": f1,
        "roc_auc": auc(is_fault, scores), "classifier_accuracy": float((named[fault] == truth[fault]).mean()),
        "confusion_columns": [*labels, "unknown"], "confusion": confusion, "per_state": per_state, "ae_bytes": len(ae_tfl), "clf_bytes": len(clf_tfl),
    }
    (a.out / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(json.dumps({k: metrics[k] for k in ("f1", "roc_auc", "classifier_accuracy", "threshold", "ae_bytes",
                                              "clf_bytes", "confusion")}, indent=2))


if __name__ == "__main__":
    main()
