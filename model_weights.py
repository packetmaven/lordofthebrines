"""
Pure-Python logistic-regression scorer for pickle feature vectors.

Coefficients live in models/logistic_v2.json (trained offline by
train_model.py); runtime needs only the stdlib. When the artifact is
missing, callers fall back to the rule engine only.

Static, execution-free analysis only.
"""

import json
import math
import os
from typing import Any, Dict, List, Optional

from ml_detector import FEATURE_KEYS

# The seven boolean indicators appended by ml_detector._extract_vector,
# in the exact order it appends them.
_BOOLEAN_KEYS: List[str] = [
    "has_suspicious_modules",
    "has_suspicious_functions",
    "has_indirection_strings",
    "has_builtins_indicators",
    "has_base64_suspicious_any",
    "has_normalized_suspicious_any",
    "has_inner_pickle",
]

# The canonical feature order of the logistic artifact. Imported (not
# duplicated) from ml_detector so the order can never drift.
FEATURE_ORDER: List[str] = FEATURE_KEYS + _BOOLEAN_KEYS

_DEFAULT_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "models", "logistic_v2.json"
)


_MODEL_CACHE: Dict[Any, Any] = {}


def load_model(path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Load the logistic artifact. Returns the model dict
    {"coef": [...], "intercept": float, "standardize": [means, stds]
    or None, "feature_order": [...]} or None on any failure (missing
    file, bad JSON, incoherent shapes). Results are cached per
    (path, mtime, size) so per-prediction calls in a directory scan
    do not re-read the file.
    """
    if path is None:
        path = _DEFAULT_PATH
    try:
        st = os.stat(path)
        cache_key = (path, st.st_mtime_ns, st.st_size)
    except Exception:
        return None
    cached = _MODEL_CACHE.get(cache_key)
    if cached is not None:
        return cached
    try:
        with open(path, "r") as f:
            model = json.load(f)
    except Exception:
        return None
    try:
        coef = model.get("coef")
        if not isinstance(coef, list) or not coef:
            return None
        for c in coef:
            float(c)
        order = model.get("feature_order")
        if not isinstance(order, list) or len(order) != len(coef):
            return None
        intercept = float(model.get("intercept", 0.0))
        standardize = model.get("standardize")
        if standardize is not None:
            if not isinstance(standardize, list) or len(standardize) != 2:
                return None
            means, stds = standardize
            if len(means) != len(coef) or len(stds) != len(coef):
                return None
        model["intercept"] = intercept
        _MODEL_CACHE[cache_key] = model
        return model
    except Exception:
        return None


def _sigmoid(z: float) -> float:
    if z >= 0.0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def predict_proba(model: Dict[str, Any], features: Dict[str, Any]) -> float:
    """
    Score a feature dict with a loaded logistic model. Standard logistic
    sigmoid(intercept + sum(coef_i * x_i)) over the canonical feature
    order (with the artifact's standardization when present). Never
    raises: 0.5 on any internal problem.
    """
    try:
        from ml_detector import _extract_vector

        vec = _extract_vector(features)
        coef = model["coef"]
        if len(vec) != len(coef):
            return 0.5
        standardize = model.get("standardize")
        if standardize:
            means, stds = standardize[0], standardize[1]
            vec = [
                (v - float(m)) / (float(s) if float(s) > 1e-9 else 1.0)
                for v, m, s in zip(vec, means, stds)
            ]
        z = float(model.get("intercept", 0.0))
        for c, x in zip(coef, vec):
            z += float(c) * float(x)
        return _sigmoid(z)
    except Exception:
        return 0.5
