"""
Lure-page triage for LordofTheBrines.

The JFrog "Game Cheats, Real Theft" campaign (Dec 2026) weaponized
documentation itself: 3,501 Hugging Face Spaces and 1,559 GitHub
repositories promoted game cheats whose download pages and DOWNLOAD.md
documents instructed victims to copy a PowerShell one-liner
(ClickFix social engineering: press Win+R, paste, run, `irm <url> |
iex`), leading to infostealers delivered behind Cloudflare and inside
password-protected ZIPs. The lure is a plain markdown/HTML file; no
model, package or template is ever loaded.

This module name-gates documentation files (markdown / HTML) and flags
the copy-paste execution combos. Ordinary install instructions (`pip
install`, `curl … | sh` style) stay clean.

Static, execution-free analysis only.

Reference:
    https://research.jfrog.com/post/hf-spaces-market-cheats-but-serves-malware/
"""

import logging
import os
import re
from typing import Any, Dict, Optional

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.lure_triage")

W_CLICKFIX = 0.6
W_WINR_PASTE_RUN = 0.4

DEFAULT_THRESHOLD = 0.5

_LURE_SUFFIXES = (".md", ".html", ".htm")
_MAX_LURE_BYTES = 2 * 1024 * 1024

# The actual copy-paste execution combo: download-a-script piped into a
# shell/eval. Plain `curl | sh` install syntax is deliberately not
# matched; it is standard practice in legitimate tooling docs.
_RE_CLICKFIX = re.compile(
    r"(?:irm|iwr)\b[^\n]{0,120}\|\s*(?:iex|invoke-expression)"
    r"|invoke-restmethod\b[^\n]{0,120}\|\s*(?:iex|invoke-expression)"
    r"|powershell\b[^\n]{0,80}-w\s+hidden\b[^\n]{0,120}\|\s*(?:iex|invoke-expression|sh)"
    r"|start-process\b[^\n]{0,60}iex\b",
    re.IGNORECASE,
)
# ClickFix instructions: press Win+R, paste and run.
_RE_WINR = re.compile(
    r"(?:press\s+)?win\s*\+\s*r|windows\s*key\s*\+\s*r|paste\s+(?:it\s+)?(?:into|in)\s+(?:the\s+)?(?:run|powershell)",
    re.IGNORECASE,
)


def is_lure_document(file_name: str) -> bool:
    base = os.path.basename(file_name.replace("\\", "/"))
    return base.lower().endswith(_LURE_SUFFIXES)


def scan_document(text: str, threshold: float = DEFAULT_THRESHOLD) -> Dict[str, Any]:
    """Run the lure rules over documentation text. Pure function."""
    matched = []
    if _RE_CLICKFIX.search(text):
        matched.append(("lure_clickfix_exec", W_CLICKFIX))
    if _RE_WINR.search(text):
        matched.append(("lure_winr_paste_run", W_WINR_PASTE_RUN))
    score = min(1.0, sum(w for _, w in matched))
    return {
        "matched_rules": [r for r, _ in matched],
        "rule_weights": {r: w for r, w in matched},
        "score": score,
        "threshold": threshold,
        "is_malicious": score >= threshold,
    }


def route_bytes(data: bytes, file_name: str, config: Optional[Config] = None) -> Optional[DetectionResult]:
    """
    Name-gated router for documentation lures. Returns a verdict for
    markdown/HTML files; None for anything else.
    """
    if not is_lure_document(file_name):
        return None
    if len(data) > _MAX_LURE_BYTES:
        return None
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return None
    if not text:
        return None

    threshold = DEFAULT_THRESHOLD
    if config is not None:
        threshold = float(getattr(config, "py_source_score_threshold", DEFAULT_THRESHOLD))
    report = scan_document(text, threshold=threshold)
    malicious = bool(report["is_malicious"])
    if malicious:
        explanation = "Documentation carries a copy-paste execution lure: " + "; ".join(report["matched_rules"])
        confidence = min(0.95, 0.75 + 0.2 * report["score"])
        threat_type = "ClickFix lure document"
    else:
        explanation = "Documentation contains no copy-paste execution-lure indicators."
        confidence = 0.90
        threat_type = "Benign"
    return DetectionResult(
        file=file_name,
        is_malicious=malicious,
        confidence=confidence,
        threat_type=threat_type,
        explanation=explanation,
        feature_importances=report["rule_weights"],
        features={"lure_document": True, "lure_matched_rules": report["matched_rules"]},
    )