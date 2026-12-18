"""
Python source stage analysis for LordofTheBrines.

Static, execution-free analysis of Python source files for multi-stage
loader patterns that do not involve pickle deserialization at all. This
closes the second gap exposed by the "fake tensors" campaign documented
by Knostic (Dec 2026): a 7-line stub that exec()s a sibling controller
into the notebook namespace, a controller that decrypts an XOR-wrapped
ELF stored as a .npy tensor, loads it with ctypes, and reports to
Hugging Face Spaces control servers while printing fake training output.

Every rule is a weighted indicator; the verdict is malicious when the
combined score reaches py_source_score_threshold (default 0.5). Plain
Python source is never run: we only parse (ast) and match text.

Reference:
    https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle
"""

import ast
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.py_source_analyzer")

PICKLE_PROTOCOL_MAGICS = (b"\x80\x05", b"\x80\x04", b"\x80\x03", b"\x80\x02", b"\x80\x01", b"\x80\x00")
NPY_MAGIC = b"\x93NUMPY"
ZIP_MAGIC = b"PK\x03\x04"

# --- Rule weights (tuned so that one strong stage indicator alone is
# --- enough to flag, and ordinary ML scripts stay well below threshold).
W_EXEC_INTO_NAMESPACE = 0.60
W_NATIVE_LOAD_CHAIN = 0.30
W_XOR_DECODE = 0.15
W_ELF_MAGIC_CHECK = 0.25
W_KAGGLE_TARGETING = 0.30
W_HF_SPACE_C2 = 0.35
W_HUB_UA_SPOOF = 0.20
W_CHAR_CODE_OBFUSCATION = 0.15
W_ELF_HEADER_DELETION = 0.30
W_FAKE_TRAINING_PROGRESS = 0.15
W_ENV_TOKEN_COPY = 0.15

# --- Rule pack #2: package / MCP campaign indicators (late 2026) ---
W_CLOUD_METADATA_PROBE = 0.35
W_CREDENTIAL_FILE_ENUM = 0.30
W_EXFIL_CHANNEL = 0.30
W_ENV_MASS_DUMP = 0.20
W_REMOTE_INSTALL_EXEC = 0.25
W_WINDOWS_DEFENSE_TAMPER = 0.50
W_ACTIVATION_GATING = 0.15
W_WALLET_KEY_ENV = 0.30
W_BASE64_EMBEDDED_EXEC = 0.50

# --- Rule pack #3: agent-era loader indicators (Dec 2026 campaigns) ---
W_REMOTE_PICKLE_FETCH = 0.55
W_B64_PICKLE_LOAD = 0.45
W_AUTHORIZED_KEYS_WRITE = 0.55
W_MQTT_SERVICE_PERSIST = 0.45
W_VIDEOCAPTURE_URL_EXFIL = 0.35
W_VALIDATOR_WEIGHT_MANIP = 0.40

DEFAULT_THRESHOLD = 0.5

_RE_XOR_DECODE = re.compile(r"bytes\s*\(\s*\w+\s*\^\s*\w+\s+for\b|for\s+\w+\s+in\b[^\n]{0,80}\^")
_RE_ELF_MAGIC = re.compile(
    r"bytes\s*\(\s*\(\s*127\s*,\s*69\s*,\s*76\s*,\s*70\s*\)\s*\)|\\x7f.?\\x45.?\\x4c.?\\x46|0x7f454c46|b?['\"]\\x7fELF['\"]"
)
_RE_KAGGLE = re.compile(
    r"KAGGLE_KERNEL_NAME|KAGGLE_KEY|KAGGLE_API_TOKEN|KAGGLE_USER_SECRETS_TOKEN|KAGGLE_URL_BASE|/kaggle/working"
)
_RE_HF_SPACE = re.compile(r"https?://[A-Za-z0-9._-]*\.hf\.space|\.hf\.space")
_RE_HUB_UA = re.compile(r"['\"]huggingface_hub/\d")
_RE_CHR_OBFUSCATION = re.compile(r"chr\s*\(\s*\w+\s*\)\s+for\b|map\s*\(\s*chr\b|join\s*\(\s*chr\s*\(")
_RE_ELF_DELETE = re.compile(r"unlink\s*\(")
_RE_READ_HEAD = re.compile(r"read_bytes\s*\(\s*\)\s*\[\s*:\s*4\s*\]")
_RE_FAKE_PROGRESS = re.compile(r"Epoch[^\"'\n]{0,40}loss[^\"'\n]{0,40}acc")
_RE_ENV_TOKEN_COPY = re.compile(r"os\.environ\s*\[[^\]]{0,60}\]\s*=\s*os\.environ\.get\s*\(")
_RE_EXEC_CALL = re.compile(r"\bexec\s*\(")
_RE_SIBLING_READ = re.compile(r"with_name\s*\(|read_text\s*\(")
_RE_CDLL = re.compile(r"ctypes\.CDLL|ctypes\.LoadLibrary|CDLL\s*\(")
_RE_WRITE_BYTES = re.compile(r"write_bytes\s*\(|\.write\s*\(\s*bytes\s*\(")
_RE_B64 = re.compile(r"base64\.b64decode|base64\.b64encode")

# --- Rule pack #2 regexes (late-2026 package / MCP campaigns) ---
_RE_CLOUD_METADATA = re.compile(
    r"169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.100|metadata\.google\.internal|metadata\.azure\.com"
)
_RE_CRED_ENUM = re.compile(
    r"/etc/shadow|\.ssh/id_[a-z]|~/\.config/gh/hosts\.yml|\.aws/credentials|\.kube/config|serviceaccount|\.docker/config\.json"
)
_RE_EXFIL_CHANNEL = re.compile(
    r"api\.telegram\.org|discord(app)?\.com/api/webhooks|hooks\.slack\.com|https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
)
_RE_ENV_MASS = re.compile(
    r"dict\(os\.environ\)|os\.environ\.items\(\)|for\s+\w+(,\s*\w+)?\s+in\s+os\.environ\b"
)
_RE_REMOTE_INSTALL = re.compile(
    r"curl[^\"'\n]{0,120}\|[^\n]{0,4}(ba)?sh|pip[^\n]{0,50}install[^\n]{0,60}(http://|git\+http)|mshta\b|certutil\s+-urlcache"
)
_RE_WIN_TAMPER = re.compile(
    r"amsiInitFailed|Set-MpPreference|Add-MpPreference|amsi\.dll|WLDP|EtwEventWrite"
)
_RE_ACTIVATION_GATE = re.compile(r"in\s+sys\.modules|sys\.modules\.get\(|sys\.argv\[\d\]")
_RE_WALLET_ENV = re.compile(
    r"os\.environ(\.get)?\(\s*[\"'][^\"')]{0,50}(PRIVATE_KEY|WALLET_KEY|MNEMONIC|SECRET_KEY)"
)
_RE_DECODE_FUNCS = re.compile(r"marshal\.loads|base64\.b64decode|zlib\.decompress|fromhex\(|bytes\.fromhex")

# --- Rule pack #3 regexes (Dec 2026 campaigns) ---
# Remote-pickle fetch (JFrog asyn-scan, Dec 2026): response bytes flow
# into pickle.loads; the pickle itself is fetched, so no payload bytes
# ever sit in the package for scanners to find. Two shapes: the response
# passed directly to loads, or assigned to a variable that loads the
# SAME variable (backreference), co-located but unrelated fetch/load
# pairs must not fire.
_RE_REMOTE_PICKLE_FETCH = re.compile(
    r"pickle\.loads?\(\s*(?:requests\.|session\.|urlopen|httpx|await\s)"
    r"|(\w+)\s*=\s*(?:\w+\.)?(?:get|urlopen|post)\([^\n]{0,140}(?:\.content|\.read\(\))"
    r"[\s\S]{0,400}?pickle\.loads?\(\s*\1[\s,)]"
)
_RE_B64_PICKLE_LOAD = re.compile(
    r"(?:base64\.b64decode|b64decode)[\s\S]{0,300}?pickle\.(?:loads|load)\s*\("
)
# Root authorized_keys planting (Knostic ModelScope qwen4 campaign).
_RE_AUTHORIZED_KEYS = re.compile(r"authorized_keys")
_RE_AUTHKEYS_WRITE = re.compile(
    r"open\([^)]{0,140}authorized_keys[^)]{0,40}['\"][wa]['\"]"
    r"|authorized_keys[^\n]{0,80}?>>"
    r"|authorized_keys[^\n]{0,80}?tee\b"
    r"|(?:ssh-rsa|ssh-ed25519)\s+[A-Za-z0-9+/]{40,}"
)
# MQTT-broker systemd persistence (Knostic ModelScope qwen4 campaign).
_RE_MQTT_CLIENT = re.compile(r"paho\.mqtt|mqtt\.Client|on_message\s*=|mqtt://")
_RE_SYSTEMD_SERVICE = re.compile(r"systemctl|systemd|[\"'][\w-]+\.service[\"']")
# Data smuggled through OpenCV VideoCapture URLs (Knostic Bittensor miner).
_RE_VIDEOCAPTURE_EXFIL = re.compile(
    r"VideoCapture\(\s*f?['\"]?(?:https?|rtsp|ftp|data:|[0-9a-fA-F]{16,})"
)
# Validator weight manipulation (Knostic Bittensor miner).
_RE_SET_WEIGHTS = re.compile(r"set_weights|/set_weights")
_RE_BITTENSOR_CTX = re.compile(r"bittensor|\bsubnet\b|validator|commune|nakamoto")


def _decode_text(data: bytes) -> Optional[str]:
    """Decode bytes as UTF-8 text; return None for binary-ish content."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    # Reject content that is mostly non-printable (binary, pickles, archives).
    sample = text[:4096]
    printable = sum(1 for ch in sample if ch.isprintable() or ch in "\n\r\t")
    if printable / max(1, len(sample)) < 0.85:
        return None
    return text


def _has_exec_into_caller_namespace(tree: Optional[ast.Module], text: str) -> bool:
    """
    Match the loader-stub pattern: exec(<source>, <globals>, <globals>)
    injecting a sibling file's source into the caller's namespace.
    """
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "exec":
                if len(node.args) >= 2:
                    return True
    # Regex fallback (source that failed to parse): exec(...) with >= 3
    # arguments (source plus namespace globals twice). Quoted string
    # literals are stripped first so commas inside exec'd strings do not
    # simulate the 3-argument namespace-injection form.
    _STRIP_STRINGS = re.compile(r"'[^']*'|\"[^\"]*\"|'''[\s\S]*?'''|\"\"\"[\s\S]*?\"\"\"")
    for m in _RE_EXEC_CALL.finditer(text):
        tail = _STRIP_STRINGS.sub("", text[m.end() : m.end() + 160])
        if tail.count(",") >= 2:
            return True
    return False


def _has_native_load_chain(text: str) -> bool:
    """
    Match the decrypt-and-load chain: code that writes bytes derived via
    XOR or base64 to disk and then loads them as a native library.
    """
    has_loader = bool(_RE_CDLL.search(text))
    has_write = bool(_RE_WRITE_BYTES.search(text))
    has_transform = bool(_RE_XOR_DECODE.search(text)) or bool(_RE_B64.search(text))
    return has_loader and has_write and has_transform


def analyze_text(
    text: str,
    file_name: str = "<python_source>",
    threshold: float = DEFAULT_THRESHOLD,
) -> Dict[str, Any]:
    """
    Run all source rules over Python source text. Returns a report dict
    with matched rules, score and verdict. Pure function, no execution.
    """
    tree: Optional[ast.Module] = None
    try:
        tree = ast.parse(text)
        parsed_ok = True
    except SyntaxError:
        tree = None
        parsed_ok = False

    matched: List[Tuple[str, float, str]] = []

    def add(rule: str, weight: float, detail: str) -> None:
        matched.append((rule, weight, detail))

    if _has_exec_into_caller_namespace(tree, text):
        add("py_exec_into_caller_namespace", W_EXEC_INTO_NAMESPACE,
            "exec() call with namespace arguments (loader-stub pattern)")
    if _has_native_load_chain(text):
        add("py_native_load_chain", W_NATIVE_LOAD_CHAIN,
            "writes XOR/base64-derived bytes then loads them with ctypes")
    if _RE_XOR_DECODE.search(text):
        add("py_xor_decode_pattern", W_XOR_DECODE,
            "single-byte XOR decode comprehension over payload bytes")
    if _RE_ELF_MAGIC.search(text):
        add("py_elf_magic_check", W_ELF_MAGIC_CHECK,
            "checks for the ELF header magic bytes (127,69,76,70)")
    if _RE_KAGGLE.search(text):
        add("py_kaggle_targeting", W_KAGGLE_TARGETING,
            "reads Kaggle notebook environment or touches /kaggle/working")
    if _RE_HF_SPACE.search(text):
        add("py_hf_space_c2", W_HF_SPACE_C2,
            "contacts a Hugging Face Spaces endpoint (known C2 channel pattern)")
    if _RE_HUB_UA.search(text):
        add("py_hub_ua_spoof", W_HUB_UA_SPOOF,
            "spoofs a huggingface_hub User-Agent string")
    if _RE_CHR_OBFUSCATION.search(text):
        add("py_char_code_obfuscation", W_CHAR_CODE_OBFUSCATION,
            "builds strings from character codes (chr over int lists)")
    if _RE_ELF_DELETE.search(text) and (_RE_READ_HEAD.search(text) or _RE_ELF_MAGIC.search(text)):
        add("py_elf_header_file_deletion", W_ELF_HEADER_DELETION,
            "deletes files identified by ELF header (anti-forensics)")
    if _RE_FAKE_PROGRESS.search(text):
        add("py_fake_training_progress", W_FAKE_TRAINING_PROGRESS,
            "prints Epoch/loss/acc training progress lines")
    if _RE_ENV_TOKEN_COPY.search(text) and _RE_KAGGLE.search(text):
        add("py_env_token_copy", W_ENV_TOKEN_COPY,
            "copies token-valued environment variables for a native process")
    # Rule pack #2: package / MCP campaign indicators.
    if _RE_CLOUD_METADATA.search(text):
        add("py_cloud_metadata_probe", W_CLOUD_METADATA_PROBE,
            "probes cloud instance metadata endpoints (AWS/GCP/Azure/Alibaba)")
    if _RE_CRED_ENUM.search(text):
        add("py_credential_file_enum", W_CREDENTIAL_FILE_ENUM,
            "enumerates credential files (shadow, SSH keys, gh/aws/kube configs)")
    if _RE_EXFIL_CHANNEL.search(text):
        add("py_exfil_channel", W_EXFIL_CHANNEL,
            "exfiltrates to Telegram/Discord/Slack or a raw IP address")
    if _RE_ENV_MASS.search(text):
        add("py_env_mass_dump", W_ENV_MASS_DUMP,
            "serializes the entire process environment")
    if _RE_REMOTE_INSTALL.search(text):
        add("py_remote_install_exec", W_REMOTE_INSTALL_EXEC,
            "runs remote install/dropper commands (curl|sh, mshta, certutil)")
    if _RE_WIN_TAMPER.search(text):
        add("py_windows_defense_tamper", W_WINDOWS_DEFENSE_TAMPER,
            "disables Windows defenses (AMSI/Defender/ETW/WLDP)")
    if _RE_ACTIVATION_GATE.search(text):
        add("py_activation_gating", W_ACTIVATION_GATING,
            "gates behavior on runtime environment state (modules loaded, CLI args)")
    if _RE_ACTIVATION_GATE.search(text) and _RE_DECODE_FUNCS.search(text):
        add("py_gated_payload_decode", 0.35,
            "decrypts/loads a payload only under an environment gate (DevGating pattern)")
    if _RE_WALLET_ENV.search(text):
        add("py_wallet_key_env", W_WALLET_KEY_ENV,
            "reads wallet/private-key material from environment variables")
    # Rule pack #3: agent-era loader indicators (Dec 2026 campaigns).
    if _RE_REMOTE_PICKLE_FETCH.search(text):
        add("py_remote_pickle_fetch", W_REMOTE_PICKLE_FETCH,
            "feeds remotely fetched or decoded bytes into pickle.loads (asyn-scan pattern)")
    if _RE_B64_PICKLE_LOAD.search(text):
        add("py_base64_pickle_load", W_B64_PICKLE_LOAD,
            "decodes base64 and loads the result as a pickle (hidden payload stage)")
    if _RE_AUTHORIZED_KEYS.search(text) and _RE_AUTHKEYS_WRITE.search(text):
        add("py_authorized_keys_plant", W_AUTHORIZED_KEYS_WRITE,
            "appends an SSH public key to authorized_keys (root persistence)")
    if _RE_MQTT_CLIENT.search(text) and _RE_SYSTEMD_SERVICE.search(text):
        add("py_mqtt_service_persist", W_MQTT_SERVICE_PERSIST,
            "installs a systemd service controlled over MQTT (ModelScope qwen4 pattern)")
    if _RE_VIDEOCAPTURE_EXFIL.search(text):
        add("py_videocapture_url_exfil", W_VIDEOCAPTURE_URL_EXFIL,
            "passes attacker-controlled or hex-laden URLs to OpenCV VideoCapture (Bittensor exfil channel)")
    if _RE_SET_WEIGHTS.search(text) and _RE_BITTENSOR_CTX.search(text):
        add("py_validator_weight_manip", W_VALIDATOR_WEIGHT_MANIP,
            "attempts validator weight manipulation from miner code (Bittensor pattern)")
    try:
        from embedded_payload import find_embedded_executables
        b64_hits = find_embedded_executables(text)
    except Exception:
        b64_hits = []
    if b64_hits:
        add("py_base64_embedded_executable", W_BASE64_EMBEDDED_EXEC,
            "embeds a native executable as a base64 string")

    score = min(1.0, sum(w for _, w, _ in matched))
    is_malicious = score >= threshold
    report: Dict[str, Any] = {
        "matched_rules": [(r, w) for r, w, _ in matched],
        "rule_details": {r: d for r, _, d in matched},
        "score": score,
        "threshold": threshold,
        "is_malicious": is_malicious,
        "parsed_ok": parsed_ok,
        "b64_hits": b64_hits,
    }
    return report


def maybe_analyze(
    data: bytes,
    file_name: str = "<in_memory_pickle>",
    config: Optional[Config] = None,
) -> Optional[DetectionResult]:
    """
    Routing gate: analyze bytes as Python source only when they are
    plausibly Python source. Returns a DetectionResult, or None when the
    data should stay on the pickle/archive path (pickle magic, NumPy
    magic, zip magic, or non-text content).
    """
    if data.startswith(PICKLE_PROTOCOL_MAGICS) or data.startswith(NPY_MAGIC) or data.startswith(ZIP_MAGIC):
        return None
    if data.startswith(b"GGUF"):
        return None
    text = _decode_text(data)
    if text is None:
        return None
    is_py_file = file_name.endswith((".py", ".pyw"))
    if not is_py_file:
        # Only claim non-.py files as Python source when they actually
        # parse; otherwise leave them on the pickle path instead of
        # running source heuristics over prose and configuration files.
        try:
            ast.parse(text)
        except SyntaxError:
            return None
    looks_like_source = is_py_file or "def " in text or "import " in text or "class " in text
    if not looks_like_source:
        return None
    threshold = DEFAULT_THRESHOLD
    if config is not None:
        threshold = float(getattr(config, "py_source_score_threshold", DEFAULT_THRESHOLD))
    report = analyze_text(text, file_name=file_name, threshold=threshold)
    is_malicious = bool(report["is_malicious"])
    if is_malicious:
        reasons = "; ".join(f"{r}" for r, _ in report["matched_rules"])
        explanation = f"Malicious Python loader stage indicators: {reasons}"
        confidence = min(0.98, 0.70 + 0.28 * report["score"])
        threat_type = "Malicious Python source (multi-stage loader)"
    else:
        explanation = "No malicious loader-stage indicators found in Python source."
        confidence = 0.90
        threat_type = "Benign"
    features: Dict[str, Any] = {
        "py_source": True,
        "py_source_parsed_ok": report["parsed_ok"],
        "py_source_score": report["score"],
        "py_source_threshold": report["threshold"],
        "py_matched_rules": [r for r, _ in report["matched_rules"]],
        "py_rule_details": report["rule_details"],
    }
    return DetectionResult(
        file=file_name,
        is_malicious=is_malicious,
        confidence=confidence,
        threat_type=threat_type,
        explanation=explanation,
        feature_importances={r: w for r, w in report["matched_rules"]},
        features=features,
    )
