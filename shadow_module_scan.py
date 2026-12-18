"""
Overwritten-module (ShadowPickle) detection for LordofTheBrines.

The ShadowPickle research (arXiv 2607.17503) demonstrated a class of
pickle attacks that evades ten SOTA model scanners, including the first
bypass of PyTorch's weights-only unpickler: the "Overwritten Module"
attack. The pickle's GLOBAL opcodes reference a module name the
scanner's allowlist considers safe ("builtins", "collections", "types",
"numpy", ...), but the attacker ships a same-named module FILE next to
the model. When the victim loads the model from that directory (with it
on sys.path, as notebook and hub workflows often do), the local module
shadows the real one and the GLOBAL resolves to attacker code.

This module detects the shape statically, at directory level: a pickle
in a directory whose GLOBAL-referenced module names match sibling .py
files that shadow standard-library or well-known framework modules.
Referencing an application's own custom module from a pickle is normal;
referencing "builtins" while shipping builtins.py next to the model is
the attack.

Static, execution-free analysis only.

Reference:
    https://arxiv.org/html/2607.17503
"""

import logging
import os
import pickletools
from typing import Any, Dict, List, Optional, Set

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.shadow_module_scan")

# Module names that should never legitimately exist as a sibling .py
# file in a model directory: standard-library built-ins, plus the
# framework modules model scanners allowlist. A repo shipping one of
# these names next to a pickle that references it is the
# overwritten-module shadow.
STDLIB_SHADOW_NAMES = frozenset(
    {
        "os", "sys", "subprocess", "builtins", "posix", "ctypes", "marshal",
        "types", "collections", "functools", "importlib", "inspect", "io",
        "socket", "threading", "signal", "base64", "codecs", "code",
        "compile", "compileall", "eval", "exec", "globals", "pickle",
        "shutil", "tempfile", "pathlib", "runpy", "site", "codeop",
        "numpy", "torch", "sklearn", "scipy", "pandas", "tensorflow", "keras",
    }
)

# File extensions treated as pickle containers for the co-location check.
_PICKLE_SUFFIXES = (".pkl", ".pickle", ".bin", ".pt", ".pth")


def extract_pickle_module_names(data: bytes) -> Set[str]:
    """
    Extract module names referenced by GLOBAL/STACK_GLOBAL opcodes.
    Protocol <= 2 GLOBAL carries "module name" in its argument; protocol
    3+ pushes module and name as string constants before STACK_GLOBAL,
    so all string constants are collected as candidates. Prefix-tolerant:
    opcodes parsed before a mid-stream fault still execute on load.
    """
    names: Set[str] = set()
    ops: List = []
    try:
        for op in pickletools.genops(data):
            ops.append(op)
    except Exception:
        pass  # EOP: the parsed prefix is still executed by the loader
    for opcode, arg, pos in ops:
        if opcode.name == "GLOBAL" and isinstance(arg, str):
            parts = arg.split(" ", 1)
            if parts:
                names.add(parts[0])
        elif opcode.name in (
            "SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING",
            "SHORT_BINUNICODE8", "BINUNICODE8",
        ) and isinstance(arg, str):
            names.add(arg)
    return names


def check_directory(dir_path: str, config: Optional[Config] = None) -> List[DetectionResult]:
    """
    Directory-level overwritten-module check: for each pickle file in the
    directory, flag when a sibling .py file shadows a GLOBAL-referenced
    module name (the ShadowPickle overwritten-module shape).
    Returns findings; an empty list means clean.
    """
    findings: List[DetectionResult] = []
    try:
        entries = sorted(os.listdir(dir_path))
    except Exception as e:
        logger.debug(f"shadow scan cannot list {dir_path}: {e}")
        return findings

    py_stems = {os.path.splitext(e)[0] for e in entries if e.endswith(".py")}
    if not py_stems:
        return findings

    pickle_files = [e for e in entries if e.endswith(_PICKLE_SUFFIXES) and os.path.isfile(os.path.join(dir_path, e))]
    if not pickle_files:
        return findings

    for pf in pickle_files:
        try:
            with open(os.path.join(dir_path, pf), "rb") as f:
                data = f.read()
        except Exception:
            continue
        # Skip zip-format .pt containers here: their pickles are inner
        # members, and the shadowing module would sit next to the archive.
        if data[:2] == b"PK":
            continue
        referenced = extract_pickle_module_names(data)
        shadowed = sorted(referenced & py_stems & STDLIB_SHADOW_NAMES)
        if not shadowed:
            continue
        findings.append(
            DetectionResult(
                file=os.path.join(dir_path, pf),
                is_malicious=True,
                confidence=0.90,
                threat_type="Overwritten-module pickle risk (ShadowPickle pattern)",
                explanation=(
                    f"pickle references module(s) {', '.join(shadowed)} while the same directory "
                    f"ships {', '.join(s + '.py' for s in shadowed)}; the local file shadows a "
                    "standard/framework module the pickle's GLOBALs resolve to at load time"
                ),
                feature_importances={},
                features={
                    "shadow_modules": shadowed,
                    "pickle_file": pf,
                    "directory": dir_path,
                },
            )
        )
    return findings