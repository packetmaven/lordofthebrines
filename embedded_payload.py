"""
Base64-embedded executable detection shared by the Python and JavaScript
source analyzers.

Malicious packages and model-side loaders increasingly embed native
payloads as base64 strings inside otherwise ordinary source files (for
example the GLASSWORM loader cluster and MCP dropper packages flagged
through late 2026). This module decodes candidate base64 runs and checks
whether the decoded bytes begin with a validated native-executable
header. Nothing is ever executed.
"""

import base64
import re
from typing import List, Dict, Any

from npy_triage import _looks_like_elf, _looks_like_macho, _looks_like_pe, SWEEP_MAGICS

_B64_RUN = re.compile(rb"[A-Za-z0-9+/]{64,}={0,2}")
_MAX_RUNS = 64


def find_embedded_executables(text) -> List[Dict[str, Any]]:
    """
    Find base64 runs in text (str or bytes) that decode to a validated
    native-executable header. Returns a list of hit dicts.
    """
    if isinstance(text, str):
        data = text.encode("utf-8", errors="replace")
    else:
        data = text
    hits: List[Dict[str, Any]] = []
    for i, m in enumerate(_B64_RUN.finditer(data)):
        if i >= _MAX_RUNS:
            break
        blob = m.group()
        # Tolerate missing padding.
        pad = (-len(blob)) % 4
        try:
            decoded = base64.b64decode(blob + b"=" * pad, validate=False)
        except Exception:
            continue
        fmt = _classify_decoded(decoded)
        if fmt is None:
            continue
        hits.append(
            {
                "format": fmt,
                "decoded_length": len(decoded),
                "b64_length": len(blob),
                "decoded_head_hex": decoded[:8].hex(),
            }
        )
    return hits


def _classify_decoded(decoded: bytes) -> Any:
    if len(decoded) < 16:
        return None
    if decoded[:4] == b"\x7fELF" and _looks_like_elf(decoded, 0):
        return "ELF"
    if decoded[:2] == b"MZ" and _looks_like_pe(decoded, 0):
        return "PE"
    for magic, name in SWEEP_MAGICS.items():
        if name.startswith("Mach-O") and decoded[:4] == magic and _looks_like_macho(decoded, 0, magic):
            return name
    return None
