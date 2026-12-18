"""
Safetensors strictness validation for LordofTheBrines.

Safetensors loaders reject a file whose declared tensors do not fill the
data region exactly, the property that defeats the trailing-data
concealment used against GGUF. Encoding that same check as a scanner
rule catches files that claim the safetensors format while hiding
trailing data, gaps or impossible extents, plus "model" files that
declare no tensors at all (the 42-byte fake model.safetensors of the
Hugging Face Load/Mine campaign, Oct-Nov 2026).

Static, execution-free analysis only.

References:
    https://www.broadcom.com/support/security-center/protection-bulletin/a-new-hugging-face-malware-distribution-campaign-delivers-cryptominers
    https://blog.fiscybersec.com/loadmine-hugging-face-trust-remote-code-gpu-miner-en
"""

import json
import logging
import os
import struct
from typing import Dict, List, Optional

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.safetensors_triage")


def parse_safetensors(data: bytes) -> Optional[Dict]:
    """
    Parse a safetensors file: 8-byte little-endian header length,
    a JSON header, then the tensor data region. Returns
    {"header": ..., "tensors": {name: (begin, end)}, "data_region": n}
    or None when the bytes are not a parseable safetensors file.
    """
    if len(data) <= 8:
        return None
    header_len = struct.unpack("<Q", data[:8])[0]
    if header_len < 2 or 8 + header_len > len(data):
        return None
    try:
        header = json.loads(data[8 : 8 + header_len].decode("utf-8"))
    except Exception:
        return None
    if not isinstance(header, dict):
        return None
    tensors = {}
    for name, spec in header.items():
        if name == "__metadata__" or not isinstance(spec, dict):
            continue
        offsets = spec.get("data_offsets")
        # Real safetensors loaders require unsigned 64-bit integer offsets
        # (JSON numbers); strings, booleans and floats are rejected by the
        # format, so treat only true ints as declared tensor extents.
        if isinstance(offsets, list) and len(offsets) == 2 and all(
            isinstance(o, int) and not isinstance(o, bool) for o in offsets
        ):
            tensors[name] = (offsets[0], offsets[1])
    return {"header": header, "tensors": tensors, "data_region": len(data) - 8 - header_len}


def route_bytes(data: bytes, file_name: str, config: Config) -> Optional[DetectionResult]:
    """
    Name-gated safetensors router. Returns a verdict for .safetensors
    files; returns None (fall through) for anything that does not parse
    as safetensors so the pickle path keeps its behavior.
    """
    if not os.path.basename(file_name).lower().endswith(".safetensors"):
        return None
    parsed = parse_safetensors(data)
    if parsed is None:
        return None
    tensors = parsed["tensors"]
    data_region = parsed["data_region"]
    reasons: List[str] = []
    if not tensors:
        if data_region > 0:
            reasons.append(f"declares no tensors but carries {data_region} bytes of data")
        else:
            reasons.append("declares no tensors (empty model)")
    else:
        intervals = sorted(tensors.values())
        max_end = max(e for _, e in intervals)
        if max_end > data_region:
            reasons.append("declared tensor extents exceed the file size")
        elif max_end < data_region:
            reasons.append(f"{data_region - max_end} bytes of undeclared trailing data")
        prev_end = 0
        gap_or_overlap = False
        for begin, end in intervals:
            if begin != prev_end:
                gap_or_overlap = True
            if end < begin:
                gap_or_overlap = True
            prev_end = max(prev_end, end)
        if gap_or_overlap:
            reasons.append("gaps or overlaps between declared tensors")
    malicious = bool(reasons)
    if malicious:
        confidence = 0.95
        threat_type = "Malformed or rigged safetensors file"
        explanation = "Safetensors strictness check failed: " + "; ".join(reasons)
    else:
        confidence = 0.90
        threat_type = "Benign"
        explanation = "Safetensors model; declared tensor extents exactly fill the data region."
    return DetectionResult(
        file=file_name,
        is_malicious=malicious,
        confidence=confidence,
        threat_type=threat_type,
        explanation=explanation,
        feature_importances={"safetensors_tensor_count": float(len(tensors))},
        features={
            "safetensors_container": True,
            "safetensors_tensor_count": len(tensors),
            "safetensors_data_region": data_region,
        },
    )
