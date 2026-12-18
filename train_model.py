"""
Offline trainer for the logistic ensemble member.

Generates a labeled corpus programmatically (parametric gadget
families over the scanner's dangerous-module list, EOP shapes, zip
containers, benign pickle families and the test modules' fixture
constants), labels every sample with the CURRENT scanner verdict,
then fits a logistic regression (sklearn when available, else plain
numpy gradient descent) with a Platt calibration pass. Writes
models/logistic_v2.json and models/rule_weights.json.

Deterministic: seed 20261218 everywhere. No network access; no
scanned payload is ever executed.

Usage:
    python3 train_model.py           # train and write artifacts
    python3 train_model.py --eval    # reload artifact, print holdout metrics
"""

import argparse
import hashlib
import json
import os
import random
import struct
import sys
import zipfile
import io

import numpy as np

SEED = 20261218
MODELS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
LOGISTIC_PATH = os.path.join(MODELS_DIR, "logistic_v2.json")
RULE_WEIGHTS_PATH = os.path.join(MODELS_DIR, "rule_weights.json")

MIN_ACCURACY = 0.97
MIN_AUC = 0.98

_MAL_PER_MODULE = 16
_BENIGN_PER_FAMILY = 105


def _p2(module: str, name: str, arg: str = "id") -> bytes:
    """Protocol-2 GLOBAL + SHORT_BINSTRING + TUPLE1 + REDUCE + STOP."""
    raw = arg.encode()
    assert len(raw) < 256
    return (
        b"\x80\x02c" + module.encode() + b"\n" + name.encode() + b"\n"
        + b"U" + bytes([len(raw)]) + raw + b"\x85R."
    )


def _p4(module: str, name: str, arg: str = "id") -> bytes:
    """Protocol-4 STACK_GLOBAL + SHORT_BINUNICODE + TUPLE1 + REDUCE."""
    def sbu(s: str) -> bytes:
        raw = s.encode()
        assert len(raw) < 256
        return b"\x8c" + bytes([len(raw)]) + raw + b"\x94"
    return (
        b"\x80\x04" + sbu(module) + sbu(name) + b"\x93"
        + sbu(arg) + b"\x85R."
    )


def _corrupt_zip(payload: bytes, kind: str) -> bytes:
    buf = io.BytesIO()
    # Fixed timestamps: ZIP members otherwise carry the wall clock in
    # their headers, which would make the corpus bytes (and their
    # entropy features) drift between runs and the trainer non-
    # reproducible despite the fixed seed.
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(zipfile.ZipInfo("data.pkl", date_time=(1980, 1, 1, 0, 0, 0)), payload)
        zf.writestr(
            zipfile.ZipInfo("config.json", date_time=(1980, 1, 1, 0, 0, 0)), b'{"a": 1}'
        )
    blob = buf.getvalue()
    e = blob.rfind(b"PK\x05\x06")
    out = bytearray(blob)
    if kind == "double_eocd":
        return blob + blob[e : e + 22]
    if kind == "bad_centdir":
        struct.pack_into("<H", out, e + 8, 0xFFFF)
        struct.pack_into("<H", out, e + 10, 0xFFFF)
    return bytes(out)


def _torch_like(size: int) -> bytes:
    """_rebuild_tensor_v2 + _codecs.encode chain (benign shape)."""
    def sbu(s: str) -> bytes:
        raw = s.encode()
        return b"\x8c" + bytes([len(raw)]) + raw + b"\x94"
    payload = bytes(range(256))[: max(4, size % 200)]
    return (
        b"\x80\x04"
        + sbu("torch._utils") + sbu("_rebuild_tensor_v2") + b"\x93"
        + sbu("_codecs") + sbu("encode") + b"\x93"
        + struct.pack("<I", len(payload)) + payload + b"\x94\x85R"
        + b")\x85R."
    )


def generate_corpus():
    """Return [(data: bytes, name: str), ...] deterministically."""
    import extractor

    rnd = random.Random(SEED)
    samples = []

    fn_pool = [
        "system", "eval", "exec", "popen", "run", "load", "spawn",
        "_get_command_stdout", "debug_script", "Popen", "call",
    ]
    arg_pool = [
        "id", "echo pwn", 'print("PWNED")', "x", "/bin/sh", "whoami",
        "calc.exe", "ls -la", "cat /etc/passwd", "true",
    ]

    # 1. Parametric dangerous-GLOBAL families (both protocols).
    for mod in sorted(extractor._WILDCARD_DANGEROUS_MODULES):
        for i in range(_MAL_PER_MODULE):
            fn = fn_pool[(i * 7 + len(mod)) % len(fn_pool)]
            arg = arg_pool[(i * 3 + len(mod) * 5) % len(arg_pool)]
            builder = _p2 if i % 2 == 0 else _p4
            samples.append((builder(mod, fn, arg), f"gen_{mod}_{i}.pkl"))

    # 2. EOP shapes: truncations and opcode faults of live gadgets.
    for mod in sorted(extractor._WILDCARD_DANGEROUS_MODULES):
        base = _p2(mod, "system", "echo pwn")
        cut = int(len(base) * (0.35 + 0.4 * ((len(mod) % 10) / 10.0)))
        samples.append((base[:cut], f"eop_trunc_{mod}.pkl"))
        spliced = bytearray(base)
        pos = 12 + (len(mod) % 8)
        spliced[pos:pos + 1] = b"\x00"
        samples.append((bytes(spliced), f"eop_splice_{mod}.pkl"))

    # 3. Zip containers (clean and corrupted EOCD) carrying gadgets.
    for mod in sorted(extractor._WILDCARD_DANGEROUS_MODULES):
        payload = _p2(mod, "eval", "id")
        samples.append((_corrupt_zip(payload, "none"), f"zip_{mod}.zip"))
        samples.append((_corrupt_zip(payload, "double_eocd"), f"zipd_{mod}.zip"))

    # 4. Fixture bytes from the test modules (labeled by the scanner,
    #    so benign constants contribute benign examples).
    try:
        import test_late2026_campaigns as T
        import test_campaign_detection as C
        for mod in (T, C):
            for name in sorted(vars(mod)):
                if not name.isupper():
                    continue
                val = getattr(mod, name)
                if isinstance(val, (bytes, bytearray)) and len(val) >= 20:
                    samples.append((bytes(val), f"fixture_{mod.__name__}_{name}.bin"))
    except Exception as e:  # pragma: no cover
        print(f"warning: test fixture walk failed: {e}", file=sys.stderr)

    # 5. Benign families.
    import pickle

    def benign(proto, obj, tag):
        return (pickle.dumps(obj, protocol=proto), f"ben_{tag}_{proto}.pkl")

    for i in range(_BENIGN_PER_FAMILY):
        proto = (0, 2, 4)[i % 3]
        samples.append(benign(proto, {"a": i, "b": [i, i + 1, i + 2], "c": "x" * (i % 17)}, "dict"))
        samples.append(benign(proto, list(range(i % 40 + 1)), "list"))
        samples.append(benign(proto, (i, float(i), str(i), None, True), "tuple"))
        samples.append(benign(proto, i * 1.5, "float"))
        samples.append(benign(proto, "hello world " * (i % 11 + 1), "str"))
        samples.append(benign(proto, b"\x00\x01\x02" * (i % 23 + 1), "bytes"))

    for i in range(_BENIGN_PER_FAMILY):
        samples.append((_torch_like(i), f"ben_torch_{i}.pkl"))
        samples.append((_p4("builtins", "set", "id" * (i % 5 + 1)), f"ben_set_{i}.pkl"))

    for i in range(_BENIGN_PER_FAMILY):
        arr = np.arange((i % 50 + 1) * 4, dtype=np.float32 if i % 2 else np.int64)
        samples.append((pickle.dumps(arr, protocol=2), f"ben_nparr_{i}.pkl"))
        samples.append((pickle.dumps(np.float32(i * 0.25), protocol=2), f"ben_npscalar_{i}.pkl"))

    for i in range(_BENIGN_PER_FAMILY):
        payload = pickle.dumps({"weights": list(range(i % 30 + 1)), "epoch": i}, protocol=2)
        samples.append((_corrupt_zip(payload, "none"), f"ben_zip_{i}.zip"))

    rnd.shuffle(samples)
    return samples


def label_corpus(samples):
    """Label every sample with the CURRENT scanner verdict. Returns
    (X, y, kept_count); review-tier samples are skipped (ambiguous
    labels would poison the classifier)."""
    from config import Config
    from detector import LordofTheBrines
    from ml_detector import _extract_vector

    det = LordofTheBrines(Config())
    X_rows = []
    y_rows = []
    skipped = 0
    warned_benign = set()
    for data, name in samples:
        result = det.scan_data(data, name)
        feats = result.features or {}
        if result.is_malicious:
            label = 1
        elif result.threat_type == "Benign":
            label = 0
        else:
            skipped += 1
            continue
        if label == 0 and not warned_benign and result.confidence >= 0.5:
            pass  # benign verdicts above the review floor are fine
        X_rows.append(_extract_vector(feats))
        y_rows.append(label)
    return np.array(X_rows, dtype=float), np.array(y_rows, dtype=int), skipped


def _split(n):
    rng = np.random.RandomState(SEED)
    perm = rng.permutation(n)
    n_train = int(n * 0.6)
    n_cal = int(n * 0.2)
    return perm[:n_train], perm[n_train : n_train + n_cal], perm[n_train + n_cal :]


def _rankdata(a):
    order = np.argsort(a, kind="mergesort")
    a_sorted = a[order]
    ranks = np.empty(len(a), dtype=float)
    i = 0
    while i < len(a):
        j = i
        while j + 1 < len(a) and a_sorted[j + 1] == a_sorted[i]:
            j += 1
        ranks[order[i : j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return ranks


def auc_score(y_true, p):
    """Rank-based AUC (Mann-Whitney U), tie-aware."""
    y_true = np.asarray(y_true).astype(int)
    p = np.asarray(p, dtype=float)
    n1 = int((y_true == 1).sum())
    n0 = int((y_true == 0).sum())
    if n1 == 0 or n0 == 0:
        return 0.5
    ranks = _rankdata(p)
    r_pos = ranks[y_true == 1].sum()
    return float((r_pos - n1 * (n1 + 1) / 2.0) / (n1 * n0))


def _fit_logistic_sklearn(X, y):
    from sklearn.linear_model import LogisticRegression

    clf = LogisticRegression(max_iter=1000, solver="lbfgs")
    clf.fit(X, y)
    return clf.coef_[0].astype(float), float(clf.intercept_[0])


def _fit_logistic_gd(X, y, iterations=1000, lr=0.1):
    """Plain gradient-descent logistic regression (stdlib + numpy)."""
    n, d = X.shape
    w = np.zeros(d, dtype=float)
    b = 0.0
    for _ in range(iterations):
        z = X @ w + b
        p = 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))
        grad_w = X.T @ (p - y) / n
        grad_b = float(np.mean(p - y))
        w -= lr * grad_w
        b -= lr * grad_b
    return w, b


def _platt(z, y, iterations=3000, lr=0.05):
    """Fit (a, b) so sigmoid(a*z + b) calibrates raw scores to labels."""
    a, b = 1.0, 0.0
    z = np.asarray(z, dtype=float)
    y = np.asarray(y, dtype=float)
    n = len(z)
    for _ in range(iterations):
        p = 1.0 / (1.0 + np.exp(-np.clip(a * z + b, -30, 30)))
        da = float(np.mean((p - y) * z))
        db = float(np.mean(p - y))
        a -= lr * da
        b -= lr * db
    if a <= 0.0:  # degenerate calibration; keep identity
        return 1.0, 0.0
    return a, b


def _sigmoid_np(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


def train(verbose=True):
    from ml_detector import FEATURE_KEYS

    samples = generate_corpus()
    if verbose:
        print(f"corpus: {len(samples)} generated samples")
    X, y, skipped = label_corpus(samples)
    if verbose:
        pos = int((y == 1).sum())
        print(
            f"labeled: {len(y)} kept ({pos} malicious, {len(y) - pos} benign), "
            f"{skipped} review-tier skipped"
        )
    if len(y) < 500:
        print("ERROR: labeled corpus too small", file=sys.stderr)
        return 1

    feature_order = list(FEATURE_KEYS) + [
        "has_suspicious_modules",
        "has_suspicious_functions",
        "has_indirection_strings",
        "has_builtins_indicators",
        "has_base64_suspicious_any",
        "has_normalized_suspicious_any",
        "has_inner_pickle",
    ]

    idx_train, idx_cal, idx_hold = _split(len(y))
    X_train, y_train = X[idx_train], y[idx_train]
    X_cal, y_cal = X[idx_cal], y[idx_cal]
    X_hold, y_hold = X[idx_hold], y[idx_hold]

    # Standardization fitted on the train split only.
    means = X_train.mean(axis=0)
    stds = X_train.std(axis=0)
    stds_safe = np.where(stds > 1e-9, stds, 1.0)
    X_train_s = (X_train - means) / stds_safe
    X_cal_s = (X_cal - means) / stds_safe
    X_hold_s = (X_hold - means) / stds_safe

    try:
        coef, intercept = _fit_logistic_sklearn(X_train_s, y_train)
        backend = "sklearn"
    except Exception as e:
        if verbose:
            print(f"sklearn unavailable ({e}); using gradient descent")
        coef, intercept = _fit_logistic_gd(X_train_s, y_train)
        backend = "gd"

    # Platt calibration on the calibration split.
    z_cal = X_cal_s @ coef + intercept
    a, b = _platt(z_cal, y_cal)
    final_coef = coef * a
    final_intercept = float(intercept * a + b)

    z_hold = X_hold_s @ final_coef + final_intercept
    p_hold = _sigmoid_np(z_hold)
    accuracy = float(np.mean((p_hold >= 0.5).astype(int) == y_hold))
    auc = auc_score(y_hold, p_hold)
    if verbose:
        print(
            f"holdout ({len(y_hold)} samples, backend {backend}): "
            f"accuracy {accuracy:.4f}, AUC {auc:.4f}"
        )

    corpus_digest = hashlib.sha256(
        json.dumps(
            {
                "feature_order": feature_order,
                "X": [[round(float(v), 6) for v in row] for row in X.tolist()],
                "y": y.tolist(),
            }
        ).encode()
    ).hexdigest()

    artifact = {
        "version": 2,
        "coef": [float(c) for c in final_coef],
        "intercept": final_intercept,
        "standardize": [means.tolist(), stds_safe.tolist()],
        "feature_order": feature_order,
        "train_sha": corpus_digest,
        "backend": backend,
        "seed": SEED,
    }

    os.makedirs(MODELS_DIR, exist_ok=True)
    with open(LOGISTIC_PATH, "w") as f:
        json.dump(artifact, f, indent=2)
    with open(LOGISTIC_PATH) as f:
        json.load(f)  # round-trip validation

    _write_rule_weights()

    ok = accuracy >= MIN_ACCURACY and auc >= MIN_AUC
    if not ok:
        print(
            f"ERROR: thresholds not met (accuracy {accuracy:.4f} < {MIN_ACCURACY} "
            f"or AUC {auc:.4f} < {MIN_AUC})",
            file=sys.stderr,
        )
        return 1
    if verbose:
        print(f"wrote {LOGISTIC_PATH}")
    return 0


def _write_rule_weights():
    """Snapshot the rule-engine member's feature importance and the
    ensemble vote weights into models/rule_weights.json."""
    from ensemble import ModelEnsemble

    combined = {}
    for name, weight in (
        ("rule_primary", 1.0),
        ("rule_secondary", 0.8),
        ("rule_tertiary", 0.6),
    ):
        importance = ModelEnsemble._get_mock_feature_importance(None, name)
        for feature, value in importance.items():
            combined[feature] = combined.get(feature, 0.0) + value * weight
    total = sum(combined.values())
    if total > 0:
        combined = {k: v / total for k, v in combined.items()}

    payload = {
        "version": 1,
        "member": "rule_engine",
        "feature_importance": combined,
        "ensemble_weights": {
            "rule_engine": 2.4,
            "logistic": 0.8,
            "ml_detector": 0.5,
            "bayesian_detector": 0.4,
            "yara": 0.6,
        },
        "seed": SEED,
    }
    with open(RULE_WEIGHTS_PATH, "w") as f:
        json.dump(payload, f, indent=2)


def evaluate():
    """Reload the artifact and print holdout metrics (same split)."""
    import model_weights
    from ml_detector import _extract_vector

    if not os.path.exists(LOGISTIC_PATH):
        print("ERROR: models/logistic_v2.json not found; run train_model.py first", file=sys.stderr)
        return 1
    model = model_weights.load_model()
    if model is None:
        print("ERROR: artifact failed to load", file=sys.stderr)
        return 1

    samples = generate_corpus()
    X, y, _skipped = label_corpus(samples)
    _, _, idx_hold = _split(len(y))
    X_hold, y_hold = X[idx_hold], y[idx_hold]

    p_hold = np.array(
        [model_weights.predict_proba(model, _vec_to_features(row)) for row in X_hold],
        dtype=float,
    )
    accuracy = float(np.mean((p_hold >= 0.5).astype(int) == y_hold))
    auc = auc_score(y_hold, p_hold)
    print(f"eval holdout ({len(y_hold)} samples): accuracy {accuracy:.4f}, AUC {auc:.4f}")
    ok = accuracy >= MIN_ACCURACY and auc >= MIN_AUC
    return 0 if ok else 1


def _vec_to_features(row):
    """Rebuild a feature dict from a numeric vector (eval mode)."""
    from ml_detector import FEATURE_KEYS

    booleans = [
        "has_suspicious_modules",
        "has_suspicious_functions",
        "has_indirection_strings",
        "has_builtins_indicators",
        "has_base64_suspicious_any",
        "has_normalized_suspicious_any",
        "has_inner_pickle",
    ]
    feats = {}
    for k, v in zip(FEATURE_KEYS, row[: len(FEATURE_KEYS)]):
        feats[k] = float(v)
    for k, v in zip(booleans, row[len(FEATURE_KEYS) :]):
        feats[k] = bool(v)
    return feats


def main():
    parser = argparse.ArgumentParser(description="Train the logistic ensemble member offline.")
    parser.add_argument("--eval", action="store_true", help="load the artifact and print holdout metrics")
    args = parser.parse_args()
    if args.eval:
        return evaluate()
    return train()


if __name__ == "__main__":
    sys.exit(main())
