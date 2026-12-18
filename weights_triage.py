"""
Weight-space triage for LordofTheBrines.

The static first stage of the LoRA-backdoor detection pipeline
demonstrated by CrowdStrike (Nov 2026) and the Neural Sentinel forensic
triage (arXiv 2611.28543): profile the weights themselves for
undisclosed modifications, and read tokenizer vocabularies for
payload-shaped tokens. Pickle scanning sees none of this class: merged
adapters carrying tool-call hijacks, shell injection or typosquatted
imports ship as perfectly valid safetensors/GGUF files with clean
formatting and zero suspicious strings.

Honesty constraints, by design:
- Weight statistics never prove intent. Every weight finding lands in
  the REVIEW tier (confidence 0.5-0.6) with named evidence, never a
  malicious verdict.
- Norms are compared as per-element scales (l2 / sqrt(elements)),
  file-internally, so legitimately large tensors (embedding tables)
  do not false-positive merely for being big.
- numpy-only; no torch dependency. safetensors and GGUF in v1;
  pickle-serialized tensor files are out of scope (they are already
  owned by the pickle pipeline).

Static, execution-free analysis only.

References:
    https://www.crowdstrike.com/en-us/blog/supply-chain-risk-from-backdoored-lora-models/
    https://arxiv.org/pdf/2611.28543
"""

import json
import logging
import math
import os
import re
from typing import Dict, List, Optional

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.weights_triage")

try:
    import numpy as _np
except Exception:  # pragma: no cover - numpy is a test-suite dependency
    _np = None

# safetensors dtype string -> numpy dtype (little-endian).
_ST_DTYPES = {
    "F64": "<f8",
    "F32": "<f4",
    "F16": "<f2",
    "I64": "<i8",
    "I32": "<i4",
    "I16": "<i2",
    "I8": "|i1",
    "U8": "|u1",
    "BOOL": "|b1",
}
_ST_BF16 = "BF16"

# Calibration knobs; every change must move a fixture with it.
MIN_TENSORS_FOR_ZSCORE = 8
SCALE_ZSCORE_THRESHOLD = 4.0
# An outlier must also be an EXTREME scale ratio versus the file
# median: real checkpoints are bimodal (LayerNorm gains sit ~50x above
# weight scales), so moderate per-layer scale differences are normal.
# The surgical-backdoor shapes are 1-2 tensors at extreme ratios.
EXTREME_SCALE_RATIO = 20.0
MAX_OUTLIER_GROUP = 2
# Small tensors (biases, LayerNorm gains) have inherently noisy scale
# estimates: the relative standard deviation of an rms estimate over n
# elements is ~1/sqrt(2n), 35% at 16 elements. Restricting the z-score
# rule to tensors of at least 64 F32 elements keeps natural sampling
# variance far below the outlier threshold.
MIN_TENSOR_BYTES_FOR_ZSCORE = 256
DOMINANT_BYTE_SHARE = 0.90
ZERO_TENSOR_MIN_BYTES = 64
MAX_RANK_ELEMENTS = 4 * 1024 * 1024
LOW_RANK_DIVISOR = 8


def _read_safetensors_tensor(data: bytes, parsed: Dict, name: str, spec: Dict):
    """
    Return (numpy array or None, byte_len, dtype_label) for one declared
    tensor of a parsed safetensors file, or (None, byte_len, dtype) for
    dtypes without a numeric reading (unknown labels, BF16 handled via
    widening, exotic 8-bit floats read as raw bytes).
    """
    begin, end = parsed["tensors"][name]
    header_len = len(data) - 8 - parsed["data_region"]
    window = data[8 + header_len + begin : 8 + header_len + end]
    dtype_label = spec.get("dtype")
    byte_len = end - begin
    if _np is None or byte_len <= 0:
        return None, byte_len, dtype_label
    if dtype_label == _ST_BF16:
        u16 = _np.frombuffer(window, dtype="<u2")
        widened = (u16.astype(_np.uint32) << 16).view(_np.float32)
        return widened, byte_len, dtype_label
    np_dtype = _ST_DTYPES.get(dtype_label)
    if np_dtype is None:
        return None, byte_len, dtype_label
    arr = _np.frombuffer(window, dtype=np_dtype)
    # Restore the declared shape (frombuffer flattens); the base-model
    # diff needs 2-D tensors for rank analysis.
    shape = spec.get("shape")
    if isinstance(shape, list) and shape and all(
        isinstance(d, int) and d >= 0 for d in shape
    ):
        expected = 1
        for d in shape:
            expected *= d
        if expected == arr.size:
            arr = arr.reshape(shape)
    return arr, byte_len, dtype_label


def profile_tensor_norms(data: bytes, file_name: str) -> Optional[List[Dict]]:
    """
    Per-tensor scale profile. Returns a list of records
    {name, dtype, byte_len, l2, rms} (rms = per-element scale:
    l2 / sqrt(element count), or the byte-domain RMS for quantized /
    opaque tensors), or None when the format is not supported or numpy
    is unavailable.
    """
    if _np is None:
        return None
    records: List[Dict] = []

    base = os.path.basename(file_name).lower()
    if base.endswith(".safetensors"):
        from safetensors_triage import parse_safetensors

        parsed = parse_safetensors(data)
        if parsed is None:
            return None
        for name, spec in parsed["header"].items():
            if name == "__metadata__" or not isinstance(spec, dict):
                continue
            if name not in parsed["tensors"]:
                continue
            arr, byte_len, dtype_label = _read_safetensors_tensor(
                data, parsed, name, spec
            )
            if arr is None:
                if byte_len > 0:
                    window = _np.frombuffer(
                        data[
                            len(data) - parsed["data_region"] :
                            len(data) - parsed["data_region"] + byte_len
                        ],
                        dtype=_np.uint8,
                    )
                    rms = float(_np.sqrt((window.astype(_np.float64) ** 2).mean()))
                    records.append(
                        {
                            "name": name,
                            "dtype": dtype_label,
                            "byte_len": byte_len,
                            "l2": float(_np.linalg.norm(window.astype(_np.float64))),
                            "rms": rms,
                        }
                    )
                continue
            f = arr.astype(_np.float64)
            l2 = float(_np.sqrt((f * f).sum()))
            rms = float(l2 / math.sqrt(max(f.size, 1)))
            records.append(
                {
                    "name": name,
                    "dtype": dtype_label,
                    "byte_len": byte_len,
                    "l2": l2,
                    "rms": rms,
                }
            )
        return records or None

    if data.startswith(b"GGUF"):
        from gguf_triage import _tensor_nbytes, parse_gguf

        parsed = parse_gguf(data)
        if parsed is None:
            return None
        data_start = parsed["data_start"]
        for t in parsed["tensors"]:
            nbytes = _tensor_nbytes(t["type"], t["dims"])
            if nbytes is None or nbytes <= 0:
                continue
            begin = data_start + t["offset"]
            if begin + nbytes > len(data):
                continue
            window = data[begin : begin + nbytes]
            if t["type"] in (0, 1):  # F32 / F16: element-domain scale
                np_dtype = "<f4" if t["type"] == 0 else "<f2"
                f = _np.frombuffer(window, dtype=np_dtype).astype(_np.float64)
                l2 = float(_np.sqrt((f * f).sum()))
                rms = float(l2 / math.sqrt(max(f.size, 1)))
            else:  # quantized / opaque blocks: byte-domain RMS
                b = _np.frombuffer(window, dtype=_np.uint8).astype(_np.float64)
                l2 = float(_np.sqrt((b * b).sum()))
                rms = float(l2 / math.sqrt(max(b.size, 1)))
            records.append(
                {
                    "name": t["name"],
                    "dtype": f"ggml-{t['type']}",
                    "byte_len": nbytes,
                    "l2": l2,
                    "rms": rms,
                }
            )
        return records or None

    return None


def analyze_profiles(records: List[Dict], file_name: str) -> Optional[DetectionResult]:
    """
    Undisclosed-modification analysis over a tensor scale profile.
    Review tier only: weight statistics prove modification, not intent.
    Returns None when the profile carries no findings (the format
    triages then own the final benign verdict).
    """
    findings: List[str] = []
    confidence = 0.50

    # 1. Outlier per-element scales. Three conditions, all required:
    #    robust statistics (median / MAD, immune to the outlier
    #    self-masking that defeats mean/std z-scores), an EXTREME
    #    scale ratio versus the file median (real checkpoints are
    #    bimodal: LayerNorm gains sit ~50x above weight scales, so
    #    moderate per-layer differences are normal), and a SMALL
    #    outlier group (legitimate heterogeneity comes in groups;
    #    surgical modifications are one or two tensors). Only tensors
    #    with at least MIN_TENSOR_BYTES_FOR_ZSCORE bytes participate:
    #    tiny bias/norm tensors have inherently noisy scale estimates.
    outliers: List[str] = []
    eligible = [r for r in records if r["byte_len"] >= MIN_TENSOR_BYTES_FOR_ZSCORE]
    if len(eligible) >= MIN_TENSORS_FOR_ZSCORE:
        vals = [math.log1p(r["rms"]) for r in eligible]
        vals_sorted = sorted(vals)
        median = vals_sorted[len(vals) // 2]
        abs_dev = sorted(abs(v - median) for v in vals)
        mad = abs_dev[len(abs_dev) // 2]
        # 1.4826 converts MAD to a sigma-equivalent for normal data.
        robust_sigma = 1.4826 * mad
        if robust_sigma <= 1e-12:
            var = sum((v - median) ** 2 for v in vals) / len(vals)
            robust_sigma = math.sqrt(var)
        rms_sorted = sorted(r["rms"] for r in eligible)
        median_rms = rms_sorted[len(rms_sorted) // 2]
        if median_rms > 0 and robust_sigma > 1e-12:
            extremes = [
                r
                for r in eligible
                if r["rms"] > EXTREME_SCALE_RATIO * median_rms
                or r["rms"] < median_rms / EXTREME_SCALE_RATIO
            ]
            if 0 < len(extremes) <= MAX_OUTLIER_GROUP:
                for r, v in zip(eligible, vals):
                    if abs(v - median) / robust_sigma > SCALE_ZSCORE_THRESHOLD:
                        if r["name"] in {e["name"] for e in extremes}:
                            outliers.append(r["name"])
                if outliers:
                    findings.append(
                        "outlier per-element weight scale in tensor(s): "
                        + ", ".join(outliers[:5])
                    )
                    confidence = 0.6 if len(outliers) >= 3 else 0.5

    # 2. All-zero tensors of non-trivial size among normal ones
    #    (camouflage padding or an appended-payload region the format
    #    check missed).
    rms_values = [r["rms"] for r in records if r["byte_len"] >= ZERO_TENSOR_MIN_BYTES]
    median_rms = sorted(rms_values)[len(rms_values) // 2] if rms_values else 0.0
    zero_names = [
        r["name"]
        for r in records
        if r["byte_len"] >= ZERO_TENSOR_MIN_BYTES and r["l2"] == 0.0 and median_rms > 0.0
    ]
    if zero_names:
        findings.append(
            "all-zero tensor(s) among non-zero siblings: " + ", ".join(zero_names[:5])
        )
        confidence = max(confidence, 0.5)

    # 3. A single dominant tensor (>90% of tensor bytes) whose scale
    #    is also an outlier (the CrowdStrike "noise-padded shell"
    #    shape).
    total_bytes = sum(r["byte_len"] for r in records)
    if total_bytes > 0 and outliers:
        for r in records:
            if r["byte_len"] / total_bytes > DOMINANT_BYTE_SHARE and r["name"] in outliers:
                findings.append(
                    f"tensor '{r['name']}' holds >90% of tensor bytes with an outlier scale"
                )
                confidence = max(confidence, 0.5)
                break

    if not findings:
        return None
    return DetectionResult(
        file=file_name,
        is_malicious=False,
        confidence=confidence,
        threat_type="Review",
        explanation=(
            "Weight-space triage: "
            + "; ".join(findings)
            + ". Weight statistics prove modification, not intent; compare against "
            "the declared base model and review manually."
        ),
        feature_importances={"weight_tensor_count": float(len(records))},
        features={
            "weights_triage": True,
            "weight_tensor_count": len(records),
            "weight_outlier_tensors": outliers,
            "weight_zero_tensors": zero_names,
        },
    )


# --- Tokenizer vocabulary scan ---------------------------------------------

_B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
_SHELL_TOKENS = ("/bin/sh", "powershell", "curl", "wget", "irm", "iex")


def _collect_tokens(obj, out: List[str], depth: int = 0) -> None:
    """Recursively collect vocabulary token strings from parsed JSON."""
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and len(k) <= 256:
                out.append(k)
            _collect_tokens(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _collect_tokens(item, out, depth + 1)
    elif isinstance(obj, str) and len(obj) <= 256:
        out.append(obj)


MERGES_MAX_TOKENS = 2_000_000


def scan_vocabulary(data: bytes, file_name: str, config: Config) -> Optional[DetectionResult]:
    """
    Payload-shaped tokenizer vocabulary check. Review tier only: the
    tokenizer of a coding model legitimately contains shell words;
    only combinations (shell token AND URL token) or embedded
    URL/base64 tokens in single vocabulary entries are flagged.
    """
    try:
        parsed = json.loads(data.decode("utf-8", errors="strict"))
    except Exception:
        return None
    tokens: List[str] = []
    if isinstance(parsed, dict):
        # tokenizer.json: vocabularies live under model.vocab and
        # added_tokens[].content; vocab.json is a flat {token: id} map.
        model = parsed.get("model")
        if isinstance(model, dict):
            _collect_tokens(model.get("vocab"), tokens)
        for at in parsed.get("added_tokens", []) or []:
            if isinstance(at, dict) and isinstance(at.get("content"), str):
                tokens.append(at["content"])
        if not tokens:
            _collect_tokens(parsed, tokens)
    return _analyze_token_set(tokens, file_name)


def scan_merges(data: bytes, file_name: str, config: Config) -> Optional[DetectionResult]:
    """
    BPE merges.txt vocabulary check. Each line is a merge pair; the
    whitespace-separated pieces are the vocabulary tokens. The same
    payload-shape rules and review tier as the JSON vocabularies
    apply; a URL split across separate merge pieces stays clean.
    """
    try:
        text = data.decode("utf-8", errors="strict")
    except Exception:
        return None
    tokens: List[str] = []
    for line in text.splitlines():
        tokens.extend(p for p in line.split() if len(p) <= 256)
        if len(tokens) >= MERGES_MAX_TOKENS:
            del tokens[MERGES_MAX_TOKENS:]
            break
    return _analyze_token_set(tokens, file_name)


def _analyze_token_set(tokens: List[str], file_name: str) -> Optional[DetectionResult]:
    """Apply the payload-shape rules to a collected vocabulary token set."""
    token_set = set(tokens)

    url_tokens = sorted(
        t for t in token_set if "http://" in t or "https://" in t
    )
    b64_tokens = sorted(t for t in token_set if _B64_TOKEN_RE.match(t))
    shellish = any(t in token_set for t in _SHELL_TOKENS)
    tool_callish = any("tool_call" in t for t in token_set)

    findings: List[str] = []
    confidence = 0.50
    if (shellish or tool_callish) and url_tokens:
        findings.append(
            "vocabulary contains shell/tool-call token(s) alongside URL token(s): "
            + ", ".join(url_tokens[:3])
        )
        confidence = 0.60
    elif url_tokens:
        findings.append("URL token(s) in vocabulary: " + ", ".join(url_tokens[:3]))
    elif b64_tokens:
        findings.append("base64-blob token(s) in vocabulary: " + ", ".join(b64_tokens[:3]))
    if not findings:
        return None
    return DetectionResult(
        file=file_name,
        is_malicious=False,
        confidence=confidence,
        threat_type="Review",
        explanation=(
            "Weight-space triage: "
            + "; ".join(findings)
            + ". Payload-shaped vocabulary is a review signal, not proof; "
            "confirm against the model's declared use before deployment."
        ),
        feature_importances={"vocab_token_count": float(len(token_set))},
        features={
            "weights_triage": True,
            "vocab_token_count": len(token_set),
            "vocab_url_tokens": url_tokens[:5],
        },
    )


# --- Base-model diff (CrowdStrike stage 1, safetensors v1) -----------------


def _effective_rank(diff: "_np.ndarray", rel_tol: float = 1e-3) -> int:
    """
    Effective rank of a difference matrix: the number of singular
    values within rel_tol of the largest. np.linalg.matrix_rank's
    default tolerance assumes the matrix was computed exactly; a
    rank-1 float32 LoRA update leaves ~1e-8 relative arithmetic noise
    in the other directions, which matrix_rank counts as rank 64.
    The spectrum-ratio criterion separates real update directions
    from arithmetic noise.
    """
    s = _np.linalg.svd(diff.astype(_np.float64), compute_uv=False)
    if s.size == 0 or s[0] <= 0:
        return 0
    return int((s > s[0] * rel_tol).sum())


def _load_safetensors_arrays(data: bytes) -> Optional[Dict[str, "_np.ndarray"]]:
    from safetensors_triage import parse_safetensors

    parsed = parse_safetensors(data)
    if parsed is None or _np is None:
        return None
    out: Dict[str, "_np.ndarray"] = {}
    for name, spec in parsed["header"].items():
        if name == "__metadata__" or not isinstance(spec, dict):
            continue
        if name not in parsed["tensors"]:
            continue
        arr, _byte_len, _dt = _read_safetensors_tensor(data, parsed, name, spec)
        if arr is not None:
            out[name] = arr
    return out


def diff_against_base(
    target_bytes: bytes, base_bytes: bytes, file_name: str
) -> DetectionResult:
    """
    Compare a suspect safetensors model against its declared base and
    classify the modification shape. Byte-identical files and clean
    low-rank (LoRA-style) merges get benign notes; undisclosed sparse
    full-rank modifications land in the review tier.
    """
    target = _load_safetensors_arrays(target_bytes)
    base = _load_safetensors_arrays(base_bytes)
    if target is None or base is None:
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.50,
            threat_type="Review",
            explanation=(
                "Base-model diff could not parse both files as safetensors; "
                "treat as untrusted and review manually."
            ),
            feature_importances={},
            features={"weights_triage": True, "diff_mode": True, "diff_parse_error": True},
        )
    t_names = set(target)
    b_names = set(base)
    if t_names != b_names:
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.50,
            threat_type="Review",
            explanation=(
                f"Base-model diff: tensor name sets differ "
                f"({len(t_names)} vs {len(b_names)}; example only-in-target: "
                f"{sorted(t_names - b_names)[:3]}); possible restructured or "
                "swapped weights. Treat as untrusted and review manually."
            ),
            feature_importances={},
            features={"weights_triage": True, "diff_mode": True},
        )

    changed: List[str] = []
    low_rank_changes = 0
    full_rank_changes = 0
    for name, t_arr in target.items():
        b_arr = base[name]
        if t_arr.dtype != b_arr.dtype or t_arr.shape != b_arr.shape:
            full_rank_changes += 1
            changed.append(name)
            continue
        if _np.array_equal(t_arr, b_arr):
            continue
        changed.append(name)
        diff = t_arr.astype(_np.float64) - b_arr.astype(_np.float64)
        if diff.ndim == 2 and diff.size <= MAX_RANK_ELEMENTS:
            rank = _effective_rank(diff)
            if rank <= max(1, min(diff.shape) // LOW_RANK_DIVISOR):
                low_rank_changes += 1
            else:
                full_rank_changes += 1
        else:
            # 1-D or too large for rank analysis: cannot classify.
            full_rank_changes += 1
    if not changed:
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.90,
            threat_type="Benign",
            explanation="Base-model diff: all tensors byte-identical to the declared base.",
            feature_importances={},
            features={"weights_triage": True, "diff_mode": True, "diff_changed_tensors": 0},
        )
    fraction = len(changed) / max(len(target), 1)
    if changed and full_rank_changes == 0 and low_rank_changes > 0:
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.90,
            threat_type="Benign",
            explanation=(
                "Base-model diff: all changed tensors are low-rank updates, the "
                "shape of a disclosed LoRA-style merge (verify the model card "
                "declares it)."
            ),
            feature_importances={},
            features={
                "weights_triage": True,
                "diff_mode": True,
                "diff_changed_tensors": len(changed),
            },
        )
    if fraction <= 0.10:
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.50,
            threat_type="Review",
            explanation=(
                f"Base-model diff: undisclosed sparse weight modification "
                f"({len(changed)} of {len(target)} tensors changed, full-rank: "
                f"{', '.join(changed[:5])}). Surgical weight edits are the "
                "backdoor-insertion shape; treat as untrusted and review manually."
            ),
            feature_importances={},
            features={
                "weights_triage": True,
                "diff_mode": True,
                "diff_changed_tensors": len(changed),
            },
        )
    if full_rank_changes and fraction <= 0.20:
        # The 10-20% band with full-rank or unclassifiable (1-D)
        # changes: too many tensors for the sparse rule, too few for a
        # credible broad fine-tune. Small models are exactly where a
        # two-tensor backdoor lands here; review rather than clear it.
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.50,
            threat_type="Review",
            explanation=(
                f"Base-model diff: {len(changed)} of {len(target)} tensors "
                f"changed with full-rank or unclassifiable edits "
                f"({', '.join(changed[:5])}); between the sparse-edit and "
                "fine-tune patterns. Treat as untrusted and review manually."
            ),
            feature_importances={},
            features={
                "weights_triage": True,
                "diff_mode": True,
                "diff_changed_tensors": len(changed),
            },
        )
    return DetectionResult(
        file=file_name,
        is_malicious=False,
        confidence=0.90,
        threat_type="Benign",
        explanation=(
            f"Base-model diff: diffuse modification pattern "
            f"({len(changed)} of {len(target)} tensors changed); consistent "
            "with a broad fine-tune. No sparse surgical edits found."
        ),
        feature_importances={},
        features={
            "weights_triage": True,
            "diff_mode": True,
            "diff_changed_tensors": len(changed),
        },
    )


# --- Router ----------------------------------------------------------------


def route_bytes(
    data: bytes, file_name: str, config: Optional[Config] = None
) -> Optional[DetectionResult]:
    """
    Weight-space router. Speaks only when it has findings:
    - vocab.json / tokenizer.json / merges.txt: payload-shaped
      vocabulary review
    - spiece.model: binary protobuf vocabulary, deliberately not
      parsed (returns None so the generic paths keep it)
    - .safetensors: outlier-scale / zero-tensor review for files whose
      strictness checks are clean (the strictness module keeps ownership
      of malformed/rigged files and of the final benign verdict)
    - GGUF: the same profile for strictness-clean models
    Returns None otherwise so the format triages keep their verdicts.
    """
    base = os.path.basename(file_name).lower()
    if base in ("vocab.json", "tokenizer.json"):
        return scan_vocabulary(data, file_name, config or Config())
    if base == "merges.txt":
        return scan_merges(data, file_name, config or Config())
    if base == "spiece.model":
        return None

    if base.endswith(".safetensors"):
        import safetensors_triage

        strict = safetensors_triage.route_bytes(data, file_name, config or Config())
        if strict is not None and strict.is_malicious:
            return None
        records = profile_tensor_norms(data, file_name)
        if records:
            return analyze_profiles(records, file_name)
        return None

    if data.startswith(b"GGUF"):
        import gguf_triage

        strict = gguf_triage.route_bytes(data, file_name, config or Config())
        if strict is not None and strict.is_malicious:
            return None
        records = profile_tensor_norms(data, file_name)
        if records:
            return analyze_profiles(records, file_name)
    return None
