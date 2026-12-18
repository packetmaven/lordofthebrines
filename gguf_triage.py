"""
GGUF container triage for LordofTheBrines.

Detects native-executable payloads appended past the last tensor of GGUF
model files, the region loaders never read, and poisoned chat templates
carried in GGUF metadata. This closes the technique documented by
Malspark (Nov 2026): the Mir2k models hid an 11.47 MB Windows RAT after
the last tensor and armed the chat template so every model reply began
with a PowerShell line carving the RAT out of the model file.

Static, execution-free analysis only: parse the header, compute the
declared end of the tensor data, and sweep any trailing bytes with the
existing XOR-sweep machinery from npy_triage.

Reference:
    https://corgea.com/research/mir2k-timdedid-hugging-face-gguf-chat-template-malware-november-2026
"""

import logging
import struct
from typing import Any, Dict, List, Optional

import npy_triage
import template_triage
from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.gguf_triage")

GGUF_MAGIC = b"GGUF"
MIN_TRAILING_BYTES = 64
SUSPICIOUS_TRAILING_BYTES = 4096

# ggml tensor type -> (elements_per_block, bytes_per_block).
# Types not listed produce an unknown size and the trailing check is
# skipped rather than guessed (no false positives from uncertainty).
_TENSOR_TYPE_SPECS = {
    0: (1, 4),     # F32
    1: (1, 2),     # F16
    2: (32, 18),   # Q4_0
    3: (32, 20),   # Q4_1
    4: (32, 22),   # Q5_0
    5: (32, 24),   # Q5_1
    6: (32, 34),   # Q8_0
    7: (32, 36),   # Q8_1
    8: (256, 84),   # Q2_K
    9: (256, 110),  # Q3_K
    10: (256, 144),  # Q4_K
    11: (256, 176),  # Q5_K
    12: (256, 210),  # Q6_K
    13: (256, 292),  # Q8_K
}


class _Reader:
    """Little cursor over GGUF bytes; raises ValueError when truncated."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def _take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("truncated GGUF")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def u32(self) -> int:
        return struct.unpack("<I", self._take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self._take(8))[0]

    def string(self) -> str:
        n = self.u64()
        return self._take(n).decode("utf-8", errors="replace")

    def value(self, vtype: int) -> Any:
        if vtype == 0:
            return self._take(1)[0]
        if vtype == 1:
            return struct.unpack("<b", self._take(1))[0]
        if vtype == 2:
            return struct.unpack("<H", self._take(2))[0]
        if vtype == 3:
            return struct.unpack("<h", self._take(2))[0]
        if vtype == 4:
            return self.u32()
        if vtype == 5:
            return struct.unpack("<i", self._take(4))[0]
        if vtype == 6:
            return struct.unpack("<f", self._take(4))[0]
        if vtype == 7:
            return bool(self._take(1)[0])
        if vtype == 8:
            return self.string()
        if vtype == 9:
            etype = self.u32()
            count = self.u64()
            return [self.value(etype) for _ in range(count)]
        if vtype == 10:
            return self.u64()
        if vtype == 11:
            return struct.unpack("<q", self._take(8))[0]
        if vtype == 12:
            return struct.unpack("<d", self._take(8))[0]
        raise ValueError("unknown GGUF value type %d" % vtype)


def _tensor_nbytes(ttype: int, dims: List[int]) -> Optional[int]:
    spec = _TENSOR_TYPE_SPECS.get(ttype)
    if spec is None or not dims:
        return None
    block, width = spec
    n = 1
    for d in dims:
        n *= d
    blocks = (n + block - 1) // block
    return blocks * width


def parse_gguf(data: bytes) -> Optional[Dict[str, Any]]:
    """
    Parse a GGUF file header. Returns metadata, tensor infos, the
    data-section start offset, and the declared end of the tensor data
    (None when a tensor type size is unknown or there are no tensors).
    """
    if not data.startswith(GGUF_MAGIC) or len(data) < 28:
        return None
    try:
        r = _Reader(data)
        r._take(4)  # magic
        version = r.u32()
        if version not in (2, 3):
            return None
        tensor_count = r.u64()
        kv_count = r.u64()
        metadata: Dict[str, Any] = {}
        for _ in range(kv_count):
            key = r.string()
            vtype = r.u32()
            metadata[key] = r.value(vtype)
        tensors = []
        for _ in range(tensor_count):
            name = r.string()
            n_dims = r.u32()
            dims = [r.u64() for _ in range(n_dims)]
            ttype = r.u32()
            offset = r.u64()
            tensors.append({"name": name, "dims": dims, "type": ttype, "offset": offset})
    except (ValueError, struct.error):
        return None
    header_end = r.pos
    alignment = metadata.get("general.alignment")
    if not isinstance(alignment, int) or alignment <= 0:
        alignment = 32
    data_start = (header_end + alignment - 1) // alignment * alignment
    expected_end: Optional[int] = None
    if tensors:
        sizes_known = True
        max_end = 0
        for t in tensors:
            nbytes = _tensor_nbytes(t["type"], t["dims"])
            if nbytes is None:
                sizes_known = False
                break
            end = t["offset"] + nbytes
            if end > max_end:
                max_end = end
        if sizes_known:
            expected_end = data_start + max_end
    else:
        expected_end = data_start
    return {
        "version": version,
        "tensor_count": tensor_count,
        "metadata": metadata,
        "tensors": tensors,
        "data_start": data_start,
        "expected_end": expected_end,
    }


def route_bytes(data: bytes, file_name: str, config: Config) -> Optional[DetectionResult]:
    """
    GGUF router: returns a DetectionResult for GGUF files (executable
    trailing-data or template-poisoning findings, or a clean verdict),
    or None for non-GGUF data.
    """
    if not data.startswith(GGUF_MAGIC):
        return None
    parsed = parse_gguf(data)
    if parsed is None:
        return None
    reasons: List[str] = []
    malicious = False
    exec_hits: List[Dict[str, Any]] = []
    trailing_bytes = 0
    if parsed["tensor_count"] == 0:
        malicious = True
        reasons.append("GGUF declares no tensors")
    if parsed["expected_end"] is not None:
        trailing = data[parsed["expected_end"] :]
        trailing_bytes = len(trailing)
        if trailing_bytes >= MIN_TRAILING_BYTES:
            exec_hits = npy_triage.xor_sweep_for_executable(trailing) + npy_triage.repeating_key_xor_sweep(trailing)
            if exec_hits:
                malicious = True
                first = exec_hits[0]
                reasons.append(
                    f"{trailing_bytes} bytes of undeclared trailing data hide a {first.get('format')} payload"
                )
            elif trailing_bytes >= SUSPICIOUS_TRAILING_BYTES:
                malicious = True
                reasons.append(f"{trailing_bytes} bytes of undeclared trailing data")
    tpl = parsed["metadata"].get("tokenizer.chat_template") or parsed["metadata"].get("chat_template")
    template_rules: List[str] = []
    if isinstance(tpl, str):
        report = template_triage.scan_template(tpl)
        template_rules = report["matched_rules"]
        if report["is_malicious"]:
            malicious = True
            reasons.append("poisoned chat template: " + ", ".join(template_rules))
    if malicious:
        confidence = 0.95 if exec_hits else 0.90
        threat_type = "Native payload hidden in GGUF model" if exec_hits else "Malicious GGUF model"
        explanation = "GGUF model triage: " + "; ".join(reasons)
    else:
        confidence = 0.90
        threat_type = "Benign"
        explanation = "GGUF model; tensor extents fill the file and the chat template is clean."
    features: Dict[str, Any] = {
        "gguf_container": True,
        "gguf_version": parsed["version"],
        "gguf_tensor_count": parsed["tensor_count"],
        "gguf_trailing_bytes": trailing_bytes,
        "gguf_exec_hits": exec_hits,
        "gguf_template_rules": template_rules,
    }
    return DetectionResult(
        file=file_name,
        is_malicious=malicious,
        confidence=confidence,
        threat_type=threat_type,
        explanation=explanation,
        feature_importances={"gguf_trailing_bytes": float(trailing_bytes)},
        features=features,
    )
