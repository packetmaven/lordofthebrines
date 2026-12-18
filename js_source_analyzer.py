"""
JavaScript source analysis for LordofTheBrines.

Static, execution-free indicator rules for JavaScript shipped inside
VSIX extension packages and npm tarballs, the carrier format of the
late-2026 editor-extension and MCP package campaigns: obfuscated loaders
fetching payloads from GitHub Releases (GLASSWORM), cloud-metadata and
environment harvesting with raw-IP or Telegram exfiltration (the @ifasn
MCP family), PowerShell droppers, credential-file enumeration (the Nx
Console IOC set) and base64-embedded executables.

Weighted rules combine into a verdict at threshold 0.5.
"""

import logging
import re
from typing import Any, Dict, Optional

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.js_source_analyzer")

W_CLOUD_METADATA = 0.35
W_EXFIL_CHANNEL = 0.35
W_ENV_HARVEST = 0.25
W_DYNAMIC_EXEC = 0.30
W_CHILD_EXEC = 0.20
W_OBFUSCATION = 0.25
W_REMOTE_PAYLOAD = 0.35
W_POWERSHELL = 0.35
W_TOKEN_HARVEST = 0.30
W_BASE64_EMBEDDED_EXEC = 0.50
# --- Unit 42 Open VSX / VM-detecting SDK campaigns (Dec 2026) ---
W_SOLIDITY_PERSIST = 0.40
W_CONTRACT_C2_EXEC = 0.35
W_VM_DETECT_EXEC = 0.35

DEFAULT_THRESHOLD = 0.5

_RE_CLOUD_METADATA = re.compile(
    r"169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.100|metadata\.google\.internal|metadata\.azure\.com"
)
_RE_EXFIL_CHANNEL = re.compile(
    r"api\.telegram\.org|discord(app)?\.com/api/webhooks|hooks\.slack\.com|https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
)
_RE_ENV_HARVEST = re.compile(
    r"JSON\.stringify\(process\.env\)|Object\.(entries|values|keys)\(process\.env\)|\.\.\.process\.env"
)
_RE_DYNAMIC_EXEC = re.compile(r"\beval\(|new\s+Function\(")
_RE_CHILD_EXEC = re.compile(r"child_process|execSync|spawnSync|execFile\(")
_RE_OBFUSCATION = re.compile(
    r"atob\(|fromCharCode|charCodeAt\(|Buffer\.from\([^)]{0,80}['\"]base64['\"]\)"
)
_RE_REMOTE_PAYLOAD = re.compile(
    r"github\.com/[^'\"\s]+/releases/download|raw\.githubusercontent\.com|gist\.githubusercontent\.com"
)
_RE_POWERSHELL = re.compile(r"powershell|mshta\b|certutil|bitsadmin|cmd\.exe")
_RE_TOKEN_HARVEST = re.compile(
    r"hosts\.yml|\.ssh/id_|\.aws/credentials|\.kube/config|serviceaccount|1Password/OpData"
)
# --- Unit 42 Open VSX campaign (Dec 2026) ---
# Ethereum-developer persistence paths (fake Solidity linter extensions).
_RE_SOLIDITY_PERSIST = re.compile(
    r"~/\.solidity/|Users[/\\]Public[/\\]solidity|\.solidity/solidity-compiler"
)
# Blockchain C2: a contract call (eth_call family) feeding the same file's
# execution path. Legitimate dApp code calls contracts; contract reads
# COMBINED with process/spawn execution in one file is the C2 shape.
# Deliberately excludes bare .call(), that is Function.prototype.call,
# ubiquitous in ordinary JavaScript, so only named contract-call shapes match.
_RE_CONTRACT_CALL = re.compile(r"\beth_call\b|\.callStatic\(|provider\.call\(|\bcontract\s*\.\s*url\s*\(")
# VM/sandbox detection alongside process execution (the tavern-ai-sdk /
# persona-ai-sdk obfuscated SDK stealers that ship VM checks). The
# lookbehind excludes flag-style compounds ("--no-sandbox",
# "chromium-sandbox") common in benign electron/Chromium tooling.
_RE_VM_DETECT = re.compile(
    r"vmware|virtualbox|qemu|hyperv|(?<![-\w])sandbox(es)?\b", re.IGNORECASE
)


def _decode_text(data: bytes) -> Optional[str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    return text


def analyze_text(text: str, threshold: float = DEFAULT_THRESHOLD) -> Dict[str, Any]:
    """Run all JS rules over source text. Pure function, no execution."""
    matched = []

    def add(rule, weight):
        matched.append((rule, weight))

    if _RE_CLOUD_METADATA.search(text):
        add("js_cloud_metadata_probe", W_CLOUD_METADATA)
    if _RE_EXFIL_CHANNEL.search(text):
        add("js_exfil_channel", W_EXFIL_CHANNEL)
    if _RE_ENV_HARVEST.search(text):
        add("js_env_harvest", W_ENV_HARVEST)
    if _RE_DYNAMIC_EXEC.search(text):
        add("js_dynamic_exec", W_DYNAMIC_EXEC)
    if _RE_CHILD_EXEC.search(text):
        add("js_child_process_exec", W_CHILD_EXEC)
    if _RE_OBFUSCATION.search(text):
        add("js_obfuscated_loader", W_OBFUSCATION)
    if _RE_REMOTE_PAYLOAD.search(text):
        add("js_remote_payload_fetch", W_REMOTE_PAYLOAD)
    if _RE_POWERSHELL.search(text):
        add("js_powershell_dropper", W_POWERSHELL)
    if _RE_TOKEN_HARVEST.search(text):
        add("js_token_harvest", W_TOKEN_HARVEST)
    if _RE_SOLIDITY_PERSIST.search(text):
        add("js_solidity_persistence", W_SOLIDITY_PERSIST)
    if _RE_CONTRACT_CALL.search(text) and _RE_CHILD_EXEC.search(text):
        add("js_contract_c2_exec", W_CONTRACT_C2_EXEC)
    if _RE_VM_DETECT.search(text) and _RE_CHILD_EXEC.search(text):
        add("js_vm_detect_exec", W_VM_DETECT_EXEC)
    try:
        from embedded_payload import find_embedded_executables
        b64_hits = find_embedded_executables(text)
    except Exception:
        b64_hits = []
    if b64_hits:
        add("js_base64_embedded_executable", W_BASE64_EMBEDDED_EXEC)

    score = min(1.0, sum(w for _, w in matched))
    return {
        "matched_rules": [(r, w) for r, w in matched],
        "score": score,
        "threshold": threshold,
        "is_malicious": score >= threshold,
        "b64_hits": b64_hits,
    }


def maybe_analyze(
    data: bytes,
    file_name: str = "<js_source>",
    config: Optional[Config] = None,
) -> Optional[DetectionResult]:
    """
    Analyze bytes as JavaScript when the name says so (or the content
    looks like CommonJS). Returns a DetectionResult, or None when the
    data should stay on another path.
    """
    if data[:4] == b"PK\x03\x04":
        return None
    text = _decode_text(data)
    if text is None:
        return None
    lower = file_name.lower()
    is_js = lower.endswith((".js", ".cjs", ".mjs"))
    if not is_js:
        # Content-gate non-JS-named files strictly: require real JS
        # module syntax, and never claim text that parses as Python;
        # otherwise a .py file mentioning "function " or "require(" in
        # prose would be shadowed away from the Python analyzer and get
        # a wrong (benign) JavaScript verdict.
        if "require(" not in text and "module.exports" not in text:
            return None
        try:
            import ast

            ast.parse(text)
            return None  # valid Python: leave it to the Python analyzer
        except SyntaxError:
            pass
    threshold = DEFAULT_THRESHOLD
    if config is not None:
        threshold = float(getattr(config, "py_source_score_threshold", DEFAULT_THRESHOLD))
    report = analyze_text(text, threshold=threshold)
    is_malicious = bool(report["is_malicious"])
    if is_malicious:
        reasons = ", ".join(r for r, _ in report["matched_rules"])
        explanation = f"Malicious JavaScript indicators: {reasons}"
        confidence = min(0.98, 0.70 + 0.28 * report["score"])
        threat_type = "Malicious JavaScript (extension/package member)"
    else:
        explanation = "No malicious indicators found in JavaScript source."
        confidence = 0.90
        threat_type = "Benign"
    features: Dict[str, Any] = {
        "js_source": True,
        "js_source_score": report["score"],
        "js_matched_rules": [r for r, _ in report["matched_rules"]],
    }
    if report["b64_hits"]:
        features["js_b64_exec_hits"] = report["b64_hits"]
    return DetectionResult(
        file=file_name,
        is_malicious=is_malicious,
        confidence=confidence,
        threat_type=threat_type,
        explanation=explanation,
        feature_importances={r: w for r, w in report["matched_rules"]},
        features=features,
    )
