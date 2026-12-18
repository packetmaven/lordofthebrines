"""
Model-artifact triage for LordofTheBrines.

Detects native executables, packed binaries and mining-dataset blobs
stored under names that claim to be model or tensor files; the
vikoatoka/lumiaser pattern (Knostic, Dec 2026: four Linux cryptominer
ELFs named qwen-7b, kimi-k3, fix-error, krig-miner, apply-data, one
UPX-packed), and native payloads embedded inside media members of
extension packages (the Duck Song pattern: a cross-platform payload
hidden in an MP4).

The check is name-gated: it only applies to files with no extension or
model-ish extensions, so legitimate tooling shipped alongside code is
never flagged. Static, execution-free analysis only.

References:
    https://www.knostic.ai/blog/cryptominers-masquerading-as-ai-models-on-hugging-face
    https://www.knostic.ai/blog/the-duck-song-malicious-solidity-extensions-hide-a-cross-platform-payload-in-an-mp4
"""

import logging
import os
import re
from typing import Any, Dict, List, Optional

from npy_triage import SWEEP_MAGICS, _looks_like_elf, _looks_like_macho, _looks_like_pe
from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.artifact_triage")

_MODELISH_SUFFIXES = (".bin", ".model", ".weights", ".ckpt", ".gguf", ".safetensors", ".pt", ".pth")
_MEDIA_SUFFIXES = (".mp4", ".png", ".jpg", ".jpeg", ".gif", ".wav", ".ico", ".webp")
# Honest standalone-executable/library names: a valid native binary under
# one of these is NOT disguised as a model artifact (the campaign signal
# is the disguise), so it returns an explicit benign verdict instead of
# falling into binary-blob heuristics. PyInstaller executables are
# claimed first by pyinstaller_triage (member-level analysis).
_PLAIN_EXEC_SUFFIXES = (".exe", ".dll", ".so", ".dylib", ".scr")
# Model-family name stems: an executable whose stem borrows a model
# family name (qwen-7b.exe) is still a model-artifact disguise.
_MODEL_NAME_STEM_RE = re.compile(
    r"(?:^|[-_.])(?:qwen|llama|kimi|deepseek|mistral|gemma|glm|phi|bert|gpt"
    r"|sdxl|sd3|sd35|flux|stable[-_]?diffusion|vae|unet|checkpoint|model"
    r"|weights|tensor)(?:$|[-_.\d])",
    re.IGNORECASE,
)


def looks_like_model_artifact(file_name: str) -> bool:
    """True for files that claim to be model/tensor artifacts by name."""
    base = os.path.basename(file_name)
    if not base:
        return False
    if base.lower().endswith(_MODELISH_SUFFIXES):
        return True
    if base.lower().endswith(_PLAIN_EXEC_SUFFIXES):
        stem = os.path.splitext(base)[0]
        if _MODEL_NAME_STEM_RE.search(stem):
            return True
    return "." not in base


def _bare_executable_findings(data: bytes) -> List[str]:
    findings: List[str] = []
    if data[:4] == b"\x7fELF" and _looks_like_elf(data, 0):
        label = "bare ELF executable"
        if b"UPX!" in data[:65536]:
            label += " (UPX-packed)"
        findings.append(label)
        return findings
    for magic, name in SWEEP_MAGICS.items():
        if name.startswith("Mach-O") and data[:4] == magic and _looks_like_macho(data, 0, magic):
            findings.append(f"bare {name} executable")
            return findings
    if data[:2] == b"MZ" and _looks_like_pe(data, 0):
        findings.append("bare PE executable")
        return findings
    if data[:4] == b"NMDS":
        findings.append("NMDS mining-dataset header")
    if b"UPX!" in data[:4096] and not findings:
        findings.append("UPX packer signature")
    return findings


def embedded_executable_findings(data: bytes) -> List[Dict[str, Any]]:
    """
    Search a whole file (e.g. a media member of an extension package)
    for validated native-executable headers at any offset. PE candidates
    ("MZ") at non-zero offsets are validated through the e_lfanew →
    "PE\\0\\0" signature, so random MZ byte pairs in media data do not
    fire; this covers the Unit 42 Open VSX campaign's .NET Trojan
    hidden inside a fake PNG.
    """
    hits: List[Dict[str, Any]] = []
    for magic, name in SWEEP_MAGICS.items():
        start = 0
        while True:
            idx = data.find(magic, start)
            if idx < 0:
                break
            start = idx + 1
            valid = False
            if name == "ELF":
                valid = _looks_like_elf(data, idx)
            elif name.startswith("Mach-O"):
                valid = _looks_like_macho(data, idx, magic)
            elif name == "PE":
                valid = _looks_like_pe(data, idx)
            if valid:
                hits.append({"format": name, "offset": idx})
                break
    return hits


def route_bytes(data: bytes, file_name: str, config: Config) -> Optional[DetectionResult]:
    """
    Artifact router: flags bare executables / packed binaries / mining
    datasets under model-artifact names, and native payloads embedded in
    media files. Returns None (fall through) for clean artifacts so that
    e.g. pickle-based .bin weights keep their existing analysis path.
    """
    base = os.path.basename(file_name)
    lower = base.lower()
    if lower.endswith(_MEDIA_SUFFIXES):
        hits = embedded_executable_findings(data)
        if hits:
            first = hits[0]
            return DetectionResult(
                file=file_name,
                is_malicious=True,
                confidence=0.95,
                threat_type="Native payload embedded in media file",
                explanation=(
                    f"Media file contains an embedded {first.get('format')} image at offset "
                    f"{first.get('offset')} (payload hidden in a media container)"
                ),
                feature_importances={"embedded_exec_count": float(len(hits))},
                features={"embedded_exec_hits": hits, "media_container": True},
            )
        # Explicit benign verdict: clean media must not fall through to
        # the pickle path, whose text heuristics fire on binary data.
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.90,
            threat_type="Benign",
            explanation="Media file; no embedded native-executable payload found.",
            feature_importances={},
            features={"media_container": True},
        )
    if not looks_like_model_artifact(file_name):
        # A valid native executable under an honest executable name is
        # not a model-artifact disguise; give it an explicit benign
        # verdict rather than letting it fall into binary blob
        # heuristics. (Model-ish and extensionless names still flag
        # below; PyInstaller archives are analyzed upstream.)
        if lower.endswith(_PLAIN_EXEC_SUFFIXES) and _bare_executable_findings(data):
            return DetectionResult(
                file=file_name,
                is_malicious=False,
                confidence=0.90,
                threat_type="Benign",
                explanation="Standalone native executable under a plain executable name (no model-artifact disguise).",
                feature_importances={},
                features={"plain_executable": True},
            )
        return None
    findings = _bare_executable_findings(data)
    if not findings:
        return None
    return DetectionResult(
        file=file_name,
        is_malicious=True,
        confidence=0.95,
        threat_type="Native executable disguised as model artifact",
        explanation="File named as a model/tensor artifact is a native executable: " + "; ".join(findings),
        feature_importances={},
        features={"artifact_findings": findings, "model_artifact": True},
    )
