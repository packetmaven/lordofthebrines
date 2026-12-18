import logging
import pickletools
import io
import re
import struct
import zipfile
import zlib
from collections import Counter, OrderedDict
from typing import Dict, Any, List, Optional, Tuple
import hashlib
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger(__name__)

# Globals referenced via GLOBAL/STACK_GLOBAL opcodes that indicate an
# execution-capable call chain in a pickle stream. Used to score the
# executed prefix of corrupted pickles (EOP concealment).
_DANGEROUS_GLOBAL_RE = re.compile(
    r"exec|eval|system|popen|spawn|subprocess|__import__|builtins|posix"
    r"|marshal|ctypes|getattr|reduce|compile|builtins|importlib",
    re.IGNORECASE,
)

# --- GLOBAL-pair classifier (late-2026 gadget research) ---
#
# The class of pickle gadgets published Sep-Dec 2026 is far wider than
# os/subprocess/eval: picklescan CVE-2026-56315 / GHSA-g38g-8gr9-h9xp
# (uuid._get_command_stdout, _osx_support/_aix_support, _pyrepl.pager,
# imaplib.IMAP4_stream, test.support.script_helper...), the doctest
# gadgets of CVE-2025-71368, the numpy.f2py/sympy eval paths and ~60 ACE
# gadgets catalogued by the PickleCloak team (USENIX Sec '26), and the
# dotted-qualname attribute chains of fickling GHSA-6jfm-qx2v-27jg.
# Denylists of raw byte substrings cannot cover this class (and raw
# matching of generic words like "encode"/"read" false-positives on
# every real numpy pickle, whose _codecs.encode REDUCE chain is standard
# dtype handling). Classification is therefore pair-based:
#
#   Tier 1 (malicious): GLOBAL/STACK_GLOBAL resolving into a
#   whole-module-dangerous module, or a known dangerous callable name,
#   or a dotted qualname (attribute-chain resolution), or a name that
#   IS a dangerous module, or builtins.<eval/exec/open/getattr/...>.
#   Tier safe (benign): model-safe module (numpy/torch/_codecs/...) with
#   a non-dangerous name.
#   Tier 2 (unknown): everything else; invocation chains through unknown
#   modules fail closed to review, mirroring weights-only's
#   "unsupported global" refusal and the GHSA-g38g recommendation to
#   treat all unknown globals as dangerous by default.

# Any GLOBAL referencing these modules is Tier 1 (whole-module wildcard).
_WILDCARD_DANGEROUS_MODULES = frozenset({
    "os", "posix", "nt", "subprocess", "_posixsubprocess", "marshal", "ctypes",
    "__main__", "importlib", "runpy", "code", "codeop", "compileall",
    "py_compile", "pydoc", "pdb", "profile", "cProfile", "trace", "pty",
    "pipes", "webbrowser", "shutil", "cgitb", "doctest", "uuid",
    "_osx_support", "_aix_support", "_pyrepl", "imaplib", "test", "tests",
    "idlelib", "logging.config", "lib2to3", "asyncio.unix_events",
    "distutils.spawn", "distutils.file_util", "site", "atexit", "ssl",
    "linecache",
})

# builtins is referenced by real model pickles (set/frozenset/complex are
# in the weights-only allowlist), so it is classified by name instead.
_BUILTINS_DANGEROUS_NAMES = frozenset({
    "eval", "exec", "compile", "open", "getattr", "__import__",
    "breakpoint", "input", "vars", "globals", "locals",
})

# Known dangerous callable names (GHSA-g38g-8gr9-h9xp, CVE-2025-71368 and
# the PickleCloak ACE-gadget catalogue). Checked against the GLOBAL name
# argument BEFORE any safe-module exemption, so numpy.f2py.myeval or
# numpy.testing.runstring still flag even though numpy is model-safe.
_DANGEROUS_GLOBAL_NAMES = frozenset({
    "system", "popen", "spawn", "spawnl", "spawnv", "execv", "execl",
    "Popen", "getoutput", "getstatusoutput",
    "eval", "eval_expr", "sympify", "lambdify",
    "debug_script", "_normalize_module", "_load_testfile",
    "_get_command_stdout", "_read_output", "_find_build_tool",
    "_read_cmd_output", "pipe_pager", "tempfile_pager", "IMAP4_stream",
    "assert_python_ok", "assert_python_failure", "_UnixSubprocessTransport",
    "_create_fn", "get_entity", "_resolve", "_install_handlers",
    "locate", "safeimport", "importfile", "pipepager", "tempfilepager",
    "_importer", "_dot_lookup", "_get_module_from_name", "resolve_name",
    "runcode", "run_command", "runstring", "_wrapfunc",
    "_ufunc_reconstruct", "myeval", "_eval_scalar", "_exec_command",
    "exec_mod_from_location", "command_by_line", "get_cmd",
})

# A GLOBAL whose NAME resolves to one of these modules hands the pickle
# a module object for chaining (the PickleBall import-through-allowed-
# module trick; a module object is never a legitimate pickle callable).
_NAME_IS_MODULE_DANGEROUS = frozenset({
    "os", "posix", "nt", "sys", "subprocess", "builtins", "marshal",
    "ctypes", "importlib", "__main__",
})

# Model-safe modules (prefix match): the weights-only / model-repo-scan
# family of allowlists. A GLOBAL chain into one of these with a
# non-dangerous name is the everyday shape of real checkpoints.
_SAFE_GLOBAL_MODULES = (
    "numpy", "torch", "tensorflow", "keras", "sklearn", "scipy", "pandas",
    "joblib", "_codecs", "codecs", "collections", "copyreg", "functools",
    "itertools", "operator", "re", "enum", "types",
    "multiprocessing.reduction", "safetensors", "h5py", "jax", "jaxlib",
    "flax", "orbax", "tensorstore", "xarray", "PIL", "cv2", "sympy",
)

# String-constant opcodes STACK_GLOBAL consumes (module then name are the
# two most recent string pushes before the opcode).
_STRING_CONST_OPCODES = (
    "SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING",
    "SHORT_BINUNICODE8", "BINUNICODE8",
)


def _is_safe_global_module(module: str) -> bool:
    for safe in _SAFE_GLOBAL_MODULES:
        if module == safe or module.startswith(safe + "."):
            return True
    return False


def _collect_global_pairs(disassembly) -> list:
    """
    Extract (module, name) pairs referenced by GLOBAL/STACK_GLOBAL
    opcodes. GLOBAL carries "module name" in its argument; STACK_GLOBAL
    consumes the two most recent string-constant pushes (module pushed
    first, name directly before the opcode).
    """
    pairs: list = []
    string_stack: list = []
    for opcode, arg, pos in disassembly:
        name = opcode.name
        if name == "GLOBAL" and isinstance(arg, str):
            parts = arg.split(" ", 1)
            pairs.append((parts[0], parts[1] if len(parts) > 1 else ""))
        elif name == "STACK_GLOBAL":
            if len(string_stack) >= 2:
                pairs.append((string_stack[-2], string_stack[-1]))
            string_stack = []
        elif name in _STRING_CONST_OPCODES and isinstance(arg, str):
            string_stack.append(arg)
    return pairs


def _classify_global_pairs(pairs):
    """
    Classify GLOBAL pairs into (suspicious_modules, suspicious_functions,
    unsafe_unknown, rendered). Tier 1 sets the ensemble's
    has_suspicious_modules / has_suspicious_functions flags; unknown
    non-safe modules set pickle_global_unsafe_modules for the detector's
    fail-closed review cap.
    """
    suspicious_modules = False
    suspicious_functions = False
    unsafe_unknown = False
    rendered: list = []
    for module, func in pairs:
        mod = (module or "").strip()
        fn = (func or "").strip()
        if not mod and not fn:
            continue
        rendered.append((mod + "." + fn) if (mod and fn) else (mod or fn))
        mod_root = mod.split(".", 1)[0]
        # Whole-module dangerous: any reference is Tier 1.
        if (
            mod in _WILDCARD_DANGEROUS_MODULES
            or mod_root in _WILDCARD_DANGEROUS_MODULES
            or mod_root.startswith("_frozen_importlib")
        ):
            suspicious_modules = True
            continue
        # Dotted qualname: pickle's find_class resolves dotted names
        # through _getattribute to arbitrary attribute paths (fickling
        # GHSA-6jfm-qx2v-27jg; PickleBall's torch.serialization chain).
        if "." in fn:
            suspicious_functions = True
            continue
        # A name that IS a dangerous module: module-object chaining.
        if fn in _NAME_IS_MODULE_DANGEROUS:
            suspicious_functions = True
            continue
        # builtins is classified by name (set/frozenset stay clean).
        if mod == "builtins":
            if fn in _BUILTINS_DANGEROUS_NAMES:
                suspicious_functions = True
            continue
        # Known dangerous callable name, checked before the safe-module
        # exemption (numpy.f2py/sympy eval paths live under safe roots).
        if fn in _DANGEROUS_GLOBAL_NAMES:
            suspicious_functions = True
            continue
        # Model-safe module with a benign name: clean. Everything else
        # is unknown and must fail closed when invoked.
        if not _is_safe_global_module(mod):
            unsafe_unknown = True
    return suspicious_modules, suspicious_functions, unsafe_unknown, rendered


def _raw_dangerous_global_scan(data: bytes) -> int:
    """
    Count GLOBAL references to whole-module-dangerous modules in raw
    bytes (the 'c<module>\\n<name>\\n' text form exists in every pickle
    protocol). Used only when disassembly faulted mid-stream, where the
    executed prefix cannot be seen (PickleFuzzer divergence #1 class).
    """
    try:
        pattern = b"c(" + b"|".join(
            m.encode() for m in sorted(_WILDCARD_DANGEROUS_MODULES)
        ) + b")\\n"
        return len(re.findall(pattern, data))
    except Exception:
        return 0


def _apply_global_pair_features(features: dict, disassembly) -> None:
    """
    Compute the scoped suspicious-module/function flags from a parsed
    disassembly and merge them into the feature dict.
    """
    pairs = _collect_global_pairs(disassembly)
    if not pairs:
        return
    susp_mod, susp_fn, unsafe_unknown, rendered = _classify_global_pairs(pairs)
    features["pickle_global_pairs"] = rendered[:20]
    if susp_mod:
        features["has_suspicious_modules"] = True
    if susp_fn:
        features["has_suspicious_functions"] = True
    if unsafe_unknown:
        features["pickle_global_unsafe_modules"] = True


# --- EDP-tolerant ZIP opening (Hide-and-Seek, USENIX Sec '26) ---
#
# Exception-Directed Programming crafts archives whose central directory
# faults the zip reader (a duplicated end-of-central-directory record, an
# impossible CD offset, a corrupt extra field, an extract_version the
# reader refuses) so the scanner aborts and never reads the member. The
# ladder below first opens the archive normally, then retries truncated
# at each EOCD candidate (a trailing duplicated EOCD stops being fatal
# once the copy is removed), and finally falls back to a local-header
# walk that inflates members directly, bypassing the central directory
# entirely. Only when nothing opens is the file marked unscannable and
# fail-closed downstream.

def _loose_zip_members(data: bytes) -> Optional[Dict[str, Dict[str, Any]]]:
    """
    Local-file-header walk over ZIP bytes. Returns {name: {"flags": int,
    "data": Optional[bytes]}} for every member with a parseable,
    in-bounds local header (None data for encrypted or
    data-descriptor members, whose content cannot be recovered this
    way), or None when the data contains no local file headers at all.
    """
    members: Dict[str, Dict[str, Any]] = {}
    found = False
    pos = 0
    while True:
        idx = data.find(b"PK\x03\x04", pos)
        if idx == -1:
            break
        found = True
        pos = idx + 4
        try:
            (_ver, flags, method, _t, _d, _crc, csize, _usize, nlen, elen) = struct.unpack(
                "<HHHHHIIIHH", data[idx + 4 : idx + 30]
            )
            name_raw = data[idx + 30 : idx + 30 + nlen]
            if len(name_raw) != nlen:
                continue
            data_start = idx + 30 + nlen + elen
            name = name_raw.decode("utf-8", errors="replace")
            if flags & 0x1:
                members[name] = {"flags": flags, "data": None}
                continue
            if flags & 0x8:
                # data descriptor: sizes are not in the local header
                members[name] = {"flags": flags, "data": None}
                continue
            if not csize or data_start + csize > len(data):
                continue
            raw = data[data_start : data_start + csize]
            if method == 0:
                members[name] = {"flags": flags, "data": raw}
            elif method == 8:
                try:
                    members[name] = {"flags": flags, "data": zlib.decompress(raw, -15)}
                except Exception:
                    continue
        except struct.error:
            continue
    if not found:
        return None
    return members


class _LooseZipView:
    """Context-manager stand-in for ZipFile over a local-header walk."""

    def __init__(self, records: Dict[str, Dict[str, Any]]) -> None:
        self._records = records

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def namelist(self):
        return list(self._records.keys())

    def infolist(self):
        class _ZI:
            pass

        out = []
        for name, rec in self._records.items():
            zi = _ZI()
            zi.filename = name
            zi.flag_bits = rec["flags"]
            out.append(zi)
        return out

    def read(self, name):
        rec = self._records.get(name)
        if rec is None or rec.get("data") is None:
            raise KeyError(name)
        return rec["data"]


def _open_zip_tolerant(data: bytes):
    """
    Open a ZIP archive tolerantly: directly, then truncated at each EOCD
    candidate, then via the local-header walk. Returns a context
    manager with namelist/infolist/read, or None when nothing opens.
    """
    try:
        return zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        pass
    start = 0
    while True:
        e = data.find(b"PK\x05\x06", start)
        if e == -1:
            break
        start = e + 1
        if e + 22 > len(data):
            continue
        try:
            comment_len = int.from_bytes(data[e + 20 : e + 22], "little")
        except Exception:
            comment_len = 0
        end = min(e + 22 + comment_len, len(data))
        if end <= e + 22:
            end = e + 22
        try:
            return zipfile.ZipFile(io.BytesIO(data[:end]))
        except Exception:
            continue
    records = _loose_zip_members(data)
    if records:
        return _LooseZipView(records)
    return None


def _looks_like_zip(data: bytes) -> bool:
    return (
        b"PK\x03\x04" in data
        or b"PK\x01\x02" in data
        or b"PK\x05\x06" in data
    )


class FeatureExtractor:
    """
    Extracts various features from pickle byte streams.
    """
    def __init__(self, config):
        self.config = config
        logger.info("Initializing feature extractor")
        # Simple bounded LRU cache for features keyed by sha256
        self._feature_cache: OrderedDict[str, Dict[str, Any]] = OrderedDict()

    def extract_features(self, data: bytes) -> Dict[str, Any]:
        features = {}
        
        # Basic file properties
        features["file_size"] = len(data)
        features["md5_hash"] = self._calculate_hash(data, "md5")
        features["sha256_hash"] = self._calculate_hash(data, "sha256")

        # Memoization: if enabled, use LRU cache keyed by sha256 for expensive subroutines
        if getattr(self.config, 'enable_feature_cache', True):
            try:
                return self._extract_features_cached(data)
            except Exception:
                # Fallback to non-cached path
                pass

        # Check cache after hashing
        cache_enabled = getattr(self.config, 'enable_feature_cache', True)
        cache_size = int(getattr(self.config, 'feature_cache_size', 2048)) or 2048

        cache_key = features["sha256_hash"]
        if cache_enabled:
            cached = self._feature_cache.get(cache_key)
            if cached is not None:
                # Move to end (most-recent)
                self._feature_cache.move_to_end(cache_key)
                return dict(cached)

        # Opcode-based features
        opcode_features = self._extract_opcode_features(data)
        features.update(opcode_features)

        # Structural features
        structural_features = self._extract_structural_features(data)
        features.update(structural_features)

        # Entropy and byte-level features
        byte_features = self._extract_byte_features(data)
        features.update(byte_features)

        # Indirection string heuristics (eval/__import__/getattr)
        indirection_features = self._extract_indirection_strings(data)
        features.update(indirection_features)

        # Obfuscation signatures (builtins.*, base64-encoded suspicious tokens)
        obfuscation_features = self._extract_obfuscation_signatures(data)
        features.update(obfuscation_features)

        # Advanced evasion indicators (pip/marshal/joblib/zip tamper)
        evasion_features = self._extract_evasion_indicators(data)
        features.update(evasion_features)

        # Framework-specific signatures (Torch, etc.)
        framework_features = self._extract_framework_signatures(data)
        features.update(framework_features)

        # Compression ratio
        features["compression_ratio"] = self._calculate_compression_ratio(data)


        # Store in cache
        if cache_enabled:
            try:
                self._feature_cache[cache_key] = dict(features)
                self._feature_cache.move_to_end(cache_key)
                while len(self._feature_cache) > cache_size:
                    self._feature_cache.popitem(last=False)
            except Exception:
                pass
        return features

    def _calculate_hash(self, data: bytes, hash_type: str) -> str:
        if hash_type == "md5":
            return hashlib.md5(data).hexdigest()
        elif hash_type == "sha256":
            return hashlib.sha256(data).hexdigest()
        return ""

    def _cache_key(self, data: bytes) -> str:
        # Only sha256 is used for the cache key
        return hashlib.sha256(data).hexdigest()

    def _maybe_parallel(self) -> ThreadPoolExecutor:
        if getattr(self.config, 'enable_parallel_archive_scanning', True):
            max_workers = int(getattr(self.config, 'max_parallel_workers', 4))
            return ThreadPoolExecutor(max_workers=max_workers)
        # Single-thread dummy executor context
        return ThreadPoolExecutor(max_workers=1)

    @lru_cache(maxsize=256)
    def _extract_features_cached(self, data: bytes) -> Dict[str, Any]:
        # lru_cache on bytes is allowed but can be memory heavy; size kept small
        # This function mirrors extract_features body but without the early cache check
        features: Dict[str, Any] = {}
        features["file_size"] = len(data)
        features["md5_hash"] = hashlib.md5(data).hexdigest()
        features["sha256_hash"] = hashlib.sha256(data).hexdigest()

        opcode_features = self._extract_opcode_features(data)
        features.update(opcode_features)

        structural_features = self._extract_structural_features(data)
        features.update(structural_features)

        byte_features = self._extract_byte_features(data)
        features.update(byte_features)

        indirection_features = self._extract_indirection_strings(data)
        features.update(indirection_features)

        obfuscation_features = self._extract_obfuscation_signatures(data)
        features.update(obfuscation_features)

        evasion_features = self._extract_evasion_indicators(data)
        features.update(evasion_features)

        framework_features = self._extract_framework_signatures(data)
        features.update(framework_features)

        features["compression_ratio"] = self._calculate_compression_ratio(data)

        return features

    def _genops_prefix(self, data: bytes) -> Tuple[List, bool]:
        """
        Incremental pickletools.genops: returns (ops, faulted) instead of
        raising. pickle.load executes opcodes until the first fault, so
        opcodes parsed before a mid-stream parse error are still executed
        by a real loader; the core of Exception-Oriented-Programming
        (EOP) scanner evasion (PickleCloak, USENIX Sec '26). Never raises.
        """
        ops: List = []
        faulted = False
        try:
            for op in pickletools.genops(data):
                ops.append(op)
        except Exception:
            faulted = True
        return ops, faulted

    def _prefix_dangerous_globals(self, ops: List) -> int:
        """
        Count references to dangerous callables in the executed prefix.
        Protocol 2 and earlier carry the target in the GLOBAL argument;
        protocol 4+ pushes module/name as unicode string constants before
        STACK_GLOBAL (whose argument is empty), so string constants are
        checked as well.
        """
        danger = 0
        for opcode, arg, pos in ops:
            if arg is None:
                continue
            if isinstance(arg, (str, bytes)) and _DANGEROUS_GLOBAL_RE.search(str(arg)):
                danger += 1
        return danger

    def _extract_opcode_features(self, data: bytes) -> Dict[str, Any]:
        features = {}
        try:
            # Prefix-tolerant disassembly (EOP fail-closed): opcodes parsed
            # before a mid-stream fault are still executed by pickle.load.
            disassembly, parse_faulted = self._genops_prefix(data)
            # Data that is not a declared pickle (no protocol header) and
            # did not parse completely is not a top-level pickle stream;
            # raise so the second-chance container paths (inner pickles in
            # ZIP/protocol-magic prefixes) run exactly as before.
            if parse_faulted and data[:1] != b"\x80":
                raise ValueError("not a complete top-level pickle stream")
            best_complete = not parse_faulted
            # Heuristic: also scan for inner pickle payloads starting at
            # protocol magic and take the largest disassembly result.
            # Prefix parses count too: an inner corrupted pickle at an
            # offset is exactly the EOP case we must not lose.
            best = disassembly
            for magic in (b"\x80\x05", b"\x80\x04", b"\x80\x03", b"\x80\x02", b"\x80\x01", b"\x80\x00"):
                start = 0
                while True:
                    idx = data.find(magic, start)
                    if idx == -1:
                        break
                    start = idx + 1
                    alt, alt_faulted = self._genops_prefix(data[idx:])
                    if len(alt) > len(best):
                        best = alt
                        best_complete = not alt_faulted
            disassembly = best
            # EOP fail-closed: the data claims to be a pickle (protocol
            # magic at offset 0, or a prefix of at least a few real
            # opcodes parsed somewhere in the file) but no complete
            # opcode parse exists. Mark it so the detector does not issue
            # a confident benign verdict on a file whose loader-executed
            # prefix we cannot fully see. The >=3-opcode floor keeps
            # random \x80\x0x byte pairs in binary weight files from
            # triggering the review downgrade.
            if (not best_complete) and (data[:1] == b"\x80" or len(best) >= 3):
                features["pickle_parse_error"] = True
                features["pickle_prefix_dangerous_globals"] = (
                    self._prefix_dangerous_globals(disassembly)
                    + _raw_dangerous_global_scan(data)
                )
            
            opcode_counts = Counter()
            suspicious_opcodes = set(self.config.suspicious_opcodes)
            total_opcodes = 0
            suspicious_opcode_count = 0

            for opcode, arg, pos in disassembly:
                opcode_counts[opcode.name] += 1
                total_opcodes += 1
                if opcode.name in suspicious_opcodes:
                    suspicious_opcode_count += 1

            features["opcode_count"] = total_opcodes
            features["suspicious_opcode_count"] = suspicious_opcode_count
            features["suspicious_opcode_ratio"] = suspicious_opcode_count / total_opcodes if total_opcodes > 0 else 0

            # Referenced module/name constants (GLOBAL arguments and the
            # string constants STACK_GLOBAL pushes). IOC enrichment for the
            # overwritten-module / ShadowPickle class: custom modules are
            # legitimate in ordinary pickles, so this is a feature, not a
            # verdict driver; the directory-level co-location check in
            # shadow_module_scan makes that call.
            referenced_names: list = []
            for opcode, arg, pos in disassembly:
                if opcode.name == "GLOBAL" and isinstance(arg, str):
                    mod = arg.split(" ", 1)[0]
                    if mod not in referenced_names:
                        referenced_names.append(mod)
                elif opcode.name in (
                    "SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING",
                    "SHORT_BINUNICODE8", "BINUNICODE8",
                ) and isinstance(arg, str) and arg not in referenced_names:
                    referenced_names.append(arg)
            features["pickle_referenced_names"] = referenced_names[:20]

            # Scoped GLOBAL-pair classification (late-2026 gadget sets):
            # replaces whole-file raw substring matching, which flagged
            # every real numpy pickle (its _codecs.encode REDUCE chain is
            # standard dtype handling) and missed the GHSA-g38g gadgets.
            _apply_global_pair_features(features, disassembly)

            # Add counts for specific opcodes
            for opcode_name, count in opcode_counts.items():
                features[f"opcode_{opcode_name}"] = count

        except Exception as e:
            logger.debug(f"Error extracting opcode features: {e}")
            # EDP fail-closed: an UNEXPECTED internal failure must not
            # fall through as an unmarked (benign) file. The deliberate
            # "not a complete top-level pickle stream" raise is control
            # flow (the container and second-chance paths follow it);
            # every other failure sets the same markers a mid-stream
            # parse fault would set, so the detector review-caps or
            # escalates.
            expected_flow = (
                isinstance(e, ValueError)
                and "not a complete top-level" in str(e)
            )
            if not expected_flow:
                features["pickle_parse_error"] = True
                features["pickle_prefix_dangerous_globals"] = _raw_dangerous_global_scan(data)
            # Second-chance: scan for protocol magic offsets in arbitrary data (prefixed tails)
            try:
                best = []
                for magic in (b"\x80\x05", b"\x80\x04", b"\x80\x03", b"\x80\x02", b"\x80\x01", b"\x80\x00"):
                    start = 0
                    while True:
                        idx = data.find(magic, start)
                        if idx == -1:
                            break
                        start = idx + 1
                        try:
                            alt = list(pickletools.genops(data[idx:]))
                            if len(alt) > len(best):
                                best = alt
                        except Exception:
                            continue
                if best:
                    opcode_counts = Counter()
                    suspicious_opcodes = set(self.config.suspicious_opcodes)
                    total_opcodes = 0
                    suspicious_opcode_count = 0
                    for opcode, arg, pos in best:
                        opcode_counts[opcode.name] += 1
                        total_opcodes += 1
                        if opcode.name in suspicious_opcodes:
                            suspicious_opcode_count += 1
                    features["opcode_count"] = total_opcodes
                    features["suspicious_opcode_count"] = suspicious_opcode_count
                    features["suspicious_opcode_ratio"] = (
                        suspicious_opcode_count / total_opcodes if total_opcodes > 0 else 0
                    )
                    for opcode_name, count in opcode_counts.items():
                        features[f"opcode_{opcode_name}"] = count
                    _apply_global_pair_features(features, best)
                    # Return early since we successfully parsed a tail pickle
                    return features
                if not best:
                    # PickleFuzzer loader-divergence class (arXiv 2605.15084):
                    # genops faults before the first opcode (e.g. hex-literal
                    # INT, which pickletools rejects with base-10 but the C
                    # loader accepts with base-0), so no disassembly exists
                    # at all while pickle.load still executes the stream.
                    # The raw 'c<module>\\n' GLOBAL text form is protocol-
                    # syntax-precise; a benign file never contains it, so
                    # any hit on an unparseable stream fails closed.
                    raw_dangerous = _raw_dangerous_global_scan(data)
                    if raw_dangerous:
                        features["pickle_parse_error"] = True
                        features["pickle_prefix_dangerous_globals"] = raw_dangerous
            except Exception:
                pass
            # Fallback: Some frameworks (e.g., TorchScript .pt) store pickles inside ZIP.
            try:
                if getattr(self.config, 'enable_zip_scanning', True) and len(data) > 4 and data[:2] == b'PK':
                    zf = _open_zip_tolerant(data)
                    if zf is None:
                        # EDP fail-closed: archive-shaped bytes (local
                        # headers or directory records present) that no
                        # tolerant reader can open must not fall through
                        # as an unscanned, confident-benign file.
                        if _looks_like_zip(data):
                            features["zip_unscannable"] = True
                    else:
                        with zf:
                            names = zf.namelist()
                            # ZIP metadata checks (CVE-2025-1944/1945 classes)
                            try:
                                suspicious_names = any(
                                    n.strip().lower() in {"..", ".", "", "nul", "con"} or n.startswith(('/','\\')) or ('..' in n)
                                    for n in names
                                )
                                features["zip_suspicious_names"] = bool(suspicious_names)
                                # Check general purpose bit flags for unsupported features
                                suspicious_flags = False
                                encrypted_members = False
                                for zi in zf.infolist():
                                    # Bits 4-15 (compression options, strong
                                    # encryption markers, unused/reserved bits) are
                                    # never set by ordinary writers; bit 0 is the
                                    # encrypted-member flag handled below.
                                    if zi.flag_bits & 0xFFF0:
                                        suspicious_flags = True
                                    # Bit 0: encrypted member. Password-protected
                                    # members cannot be scanned at all; the JFrog
                                    # Spaces campaign shipped infostealers exactly
                                    # this way to defeat archive scanners.
                                    if zi.flag_bits & 0x1:
                                        encrypted_members = True
                                features["zip_suspicious_flags"] = bool(suspicious_flags)
                                features["zip_encrypted_members"] = bool(encrypted_members)
                            except Exception:
                                pass
                            # Prefer common pickle payload names first
                            candidate_names = []
                            for preferred in ("data.pkl", "pickle", "model.pkl"):
                                if preferred in names:
                                    candidate_names.append(preferred)
                            candidate_names.extend([n for n in names if n.endswith((".pkl", ".pickle"))])
                            # Deduplicate while preserving order
                            seen = set()
                            ordered = []
                            for n in candidate_names:
                                if n not in seen:
                                    ordered.append(n)
                                    seen.add(n)
                            # Optionally parallelize scanning of candidate inner pickles
                            def _scan_inner(name: str) -> Dict[str, Any]:
                                out: Dict[str, Any] = {}
                                inner = b""
                                try:
                                    try:
                                        inner = zf.read(name)
                                    except Exception:
                                        # EDP recovery: a member that the
                                        # directory-based reader cannot fetch
                                        # (impossible CD offset or extent)
                                        # is re-read through the local-header
                                        # walk, bypassing the directory.
                                        loose = _loose_zip_members(data)
                                        if loose is None or name not in loose:
                                            features["zip_unscannable"] = True
                                            raise
                                        inner = loose[name].get("data") or b""
                                        if not inner:
                                            features["zip_unscannable"] = True
                                    # Try direct disassembly; on failure, scan for protocol magic offsets
                                    try:
                                        disassembly = list(pickletools.genops(inner))
                                    except Exception:
                                        best_inner = []
                                        for magic2 in (b"\x80\x05", b"\x80\x04", b"\x80\x03", b"\x80\x02", b"\x80\x01", b"\x80\x00"):
                                            s2 = 0
                                            while True:
                                                j = inner.find(magic2, s2)
                                                if j == -1:
                                                    break
                                                s2 = j + 1
                                                try:
                                                    alt2 = list(pickletools.genops(inner[j:]))
                                                    if len(alt2) > len(best_inner):
                                                        best_inner = alt2
                                                except Exception:
                                                    continue
                                        if best_inner:
                                            disassembly = best_inner
                                        else:
                                            raise
                                    opcode_counts = Counter()
                                    suspicious_opcodes = set(self.config.suspicious_opcodes)
                                    total_opcodes = 0
                                    suspicious_opcode_count = 0
                                    for opcode, arg, pos in disassembly:
                                        opcode_counts[opcode.name] += 1
                                        total_opcodes += 1
                                        if opcode.name in suspicious_opcodes:
                                            suspicious_opcode_count += 1
                                    out["opcode_count"] = total_opcodes
                                    out["suspicious_opcode_count"] = suspicious_opcode_count
                                    out["suspicious_opcode_ratio"] = (
                                        suspicious_opcode_count / total_opcodes if total_opcodes > 0 else 0
                                    )
                                    for opcode_name, count in opcode_counts.items():
                                        out[f"opcode_{opcode_name}"] = count
                                    out["has_inner_pickle"] = True
                                    out["container_type"] = "zip"
                                    # Scoped GLOBAL-pair classification on the
                                    # inner pickle's disassembly (same rules
                                    # as the loose path); without it, an
                                    # inner dangerous GLOBAL chain never
                                    # sets the tier-1 flags.
                                    try:
                                        _apply_global_pair_features(out, disassembly)
                                    except Exception:
                                        pass
                                    # structural heuristics for inner
                                    try:
                                        if b'__reduce__' in inner or b'__setstate__' in inner:
                                            out["has_functions"] = True
                                        if b'import' in inner or b'os.system' in inner or b'subprocess' in inner:
                                            out["has_modules"] = True
                                    except Exception:
                                        pass
                                except Exception:
                                    try:
                                        out["has_pickle_name_only"] = True
                                        out["container_type"] = "zip"
                                        # EOP fail-closed: the inner pickle
                                        # (e.g. a .pt archive's data.pkl)
                                        # exists but no complete parse of it
                                        # was possible.
                                        if inner:
                                            prefix_ops, _f = self._genops_prefix(inner)
                                            if prefix_ops or inner[:1] == b"\x80":
                                                out["pickle_parse_error"] = True
                                                out["pickle_prefix_dangerous_globals"] = (
                                                    self._prefix_dangerous_globals(prefix_ops)
                                                )
                                    except Exception:
                                        pass
                                return out

                            if getattr(self.config, 'enable_parallel_archive_scanning', True):
                                with self._maybe_parallel() as pool:
                                    futs = {pool.submit(_scan_inner, name): name for name in ordered}
                                    for fut in as_completed(futs):
                                        res = fut.result()
                                        # Prefer the first successful inner pickle disassembly result
                                        if res.get("has_inner_pickle"):
                                            features.update(res)
                                            return features
                                        # Otherwise merge weak signals conservatively
                                        if res.get("has_pickle_name_only") and not features.get("has_pickle_name_only"):
                                            features.update(res)
                                    # Do not return here; fall through to nested zip scanning
                            else:
                                for name in ordered:
                                    res = _scan_inner(name)
                                    if res.get("has_inner_pickle"):
                                        features.update(res)
                                        return features
                                    if res.get("has_pickle_name_only") and not features.get("has_pickle_name_only"):
                                        features.update(res)
                                # Do not return here; fall through to nested zip scanning
                            # Limited nested ZIP support: search inner zips for embedded pickles
                            if getattr(self.config, 'enable_nested_zip_scanning', True):
                                # Mark presence of nested zip containers
                                try:
                                    if any(n.lower().endswith((".zip", ".pt", ".pth")) for n in names):
                                        features["has_nested_zip"] = True
                                except Exception:
                                    pass
                                for name in names:
                                    try:
                                        if not name.lower().endswith((".zip", ".pt", ".pth")):
                                            continue
                                        try:
                                            nested = zf.read(name)
                                        except Exception:
                                            # EDP recovery: the directory-based
                                            # reader faults on this member
                                            # (impossible CD offset or extent);
                                            # re-read it through the
                                            # local-header walk, as the outer
                                            # _scan_inner path does.
                                            loose = _loose_zip_members(data)
                                            if loose is None or name not in loose:
                                                features["zip_unscannable"] = True
                                                continue
                                            nested = loose[name].get("data") or b""
                                            if not nested:
                                                features["zip_unscannable"] = True
                                                continue
                                        if len(nested) > 4 and nested[:2] == b'PK':
                                            # EDP-tolerant opening for the
                                            # nested archive too: a corrupted
                                            # inner central directory must not
                                            # hide the inner pickle.
                                            nz = _open_zip_tolerant(nested)
                                            if nz is None:
                                                if _looks_like_zip(nested):
                                                    features["zip_unscannable"] = True
                                                continue
                                            with nz:
                                                nnames = nz.namelist()
                                                # If any inner name looks like a pickle, record weak signal only
                                                try:
                                                    if any(n.endswith((".pkl", ".pickle")) for n in nnames):
                                                        features["has_pickle_name_only"] = True
                                                        features["container_type"] = "zip:nested"
                                                except Exception:
                                                    pass
                                                # Prefer known names then any *.pkl/*.pickle
                                                preferred = [pf for pf in ("data.pkl", "pickle", "model.pkl") if pf in nnames]
                                                scan_list = preferred + [n for n in nnames if n.endswith((".pkl", ".pickle")) and n not in preferred]
                                                for pf in scan_list:
                                                    try:
                                                        inner = nz.read(pf)
                                                    except Exception:
                                                        # EDP recovery: the same
                                                        # directory-bypass re-read
                                                        # as the outer path; a
                                                        # member the directory
                                                        # reader cannot fetch is
                                                        # recovered through the
                                                        # local-header walk, and
                                                        # an unrecoverable member
                                                        # fails closed.
                                                        loose = _loose_zip_members(nested)
                                                        if loose is None or pf not in loose:
                                                            features["zip_unscannable"] = True
                                                            continue
                                                        inner = loose[pf].get("data") or b""
                                                        if not inner:
                                                            features["zip_unscannable"] = True
                                                            continue
                                                    # Try direct disassembly; on failure, scan for protocol magic offsets
                                                    try:
                                                        disassembly = list(pickletools.genops(inner))
                                                    except Exception:
                                                        best_inner = []
                                                        for magic2 in (b"\x80\x05", b"\x80\x04", b"\x80\x03", b"\x80\x02", b"\x80\x01", b"\x80\x00"):
                                                            s2 = 0
                                                            while True:
                                                                j = inner.find(magic2, s2)
                                                                if j == -1:
                                                                    break
                                                                s2 = j + 1
                                                                try:
                                                                    alt2 = list(pickletools.genops(inner[j:]))
                                                                    if len(alt2) > len(best_inner):
                                                                        best_inner = alt2
                                                                except Exception:
                                                                    continue
                                                        if best_inner:
                                                            disassembly = best_inner
                                                        else:
                                                            continue
                                                    opcode_counts = Counter()
                                                    suspicious_opcodes = set(self.config.suspicious_opcodes)
                                                    total_opcodes = 0
                                                    suspicious_opcode_count = 0
                                                    for opcode, arg, pos in disassembly:
                                                        opcode_counts[opcode.name] += 1
                                                        total_opcodes += 1
                                                        if opcode.name in suspicious_opcodes:
                                                            suspicious_opcode_count += 1
                                                    features["opcode_count"] = total_opcodes
                                                    features["suspicious_opcode_count"] = suspicious_opcode_count
                                                    features["suspicious_opcode_ratio"] = (
                                                        suspicious_opcode_count / total_opcodes if total_opcodes > 0 else 0
                                                    )
                                                    for opcode_name, count in opcode_counts.items():
                                                        features[f"opcode_{opcode_name}"] = count
                                                    # Structural and string checks on nested inner pickle
                                                    features["has_inner_pickle"] = True
                                                    features["container_type"] = "zip:nested"
                                                    try:
                                                        if b'__reduce__' in inner or b'__setstate__' in inner:
                                                            features["has_functions"] = True
                                                        if b'import' in inner or b'os.system' in inner or b'subprocess' in inner:
                                                            features["has_modules"] = True
                                                    except Exception:
                                                        pass
                                                    # Scoped GLOBAL-pair classification
                                                    # on the inner pickle's disassembly
                                                    # (same rules as the loose path).
                                                    try:
                                                        _apply_global_pair_features(features, disassembly)
                                                    except Exception:
                                                        pass
                                                    return features
                                    except Exception:
                                        continue
            except Exception as zip_e:
                logger.debug(f"ZIP pickle fallback failed: {zip_e}")
            # Optional 7z support if py7zr is available
            try:
                if getattr(self.config, 'enable_7z_scanning', True) and len(data) > 2 and data[:2] == b'7z':
                    try:
                        import py7zr  # type: ignore
                    except Exception:
                        raise RuntimeError("py7zr not installed")
                    with py7zr.SevenZipFile(io.BytesIO(data), mode='r') as z:
                        names = z.getnames()
                        for name in names:
                            if not (name.endswith('.pkl') or name.endswith('.pickle')):
                                continue
                            try:
                                # Prefer in-memory read if available
                                try:
                                    files = z.read([name])
                                    blob = files.get(name)
                                    if hasattr(blob, 'read'):
                                        inner = blob.read()
                                    else:
                                        inner = bytes(blob) if not isinstance(blob, (bytes, bytearray)) else blob
                                except Exception:
                                    # Fallback to extract to temp directory
                                    import tempfile
                                    import os
                                    with tempfile.TemporaryDirectory() as tmpd:
                                        z.extract(targets=[name], path=tmpd)
                                        fpath = os.path.join(tmpd, name)
                                        with open(fpath, 'rb') as fh:
                                            inner = fh.read()

                                # Try direct disassembly; on failure, scan for protocol magic offsets
                                try:
                                    disassembly = list(pickletools.genops(inner))
                                except Exception:
                                    best_inner = []
                                    for magic2 in (b"\x80\x05", b"\x80\x04", b"\x80\x03", b"\x80\x02", b"\x80\x01", b"\x80\x00"):
                                        s2 = 0
                                        while True:
                                            j = inner.find(magic2, s2)
                                            if j == -1:
                                                break
                                            s2 = j + 1
                                            try:
                                                alt2 = list(pickletools.genops(inner[j:]))
                                                if len(alt2) > len(best_inner):
                                                    best_inner = alt2
                                            except Exception:
                                                continue
                                    if best_inner:
                                        disassembly = best_inner
                                    else:
                                        raise
                                opcode_counts = Counter()
                                suspicious_opcodes = set(self.config.suspicious_opcodes)
                                total_opcodes = 0
                                suspicious_opcode_count = 0
                                for opcode, arg, pos in disassembly:
                                    opcode_counts[opcode.name] += 1
                                    total_opcodes += 1
                                    if opcode.name in suspicious_opcodes:
                                        suspicious_opcode_count += 1
                                features["opcode_count"] = total_opcodes
                                features["suspicious_opcode_count"] = suspicious_opcode_count
                                features["suspicious_opcode_ratio"] = (
                                    suspicious_opcode_count / total_opcodes if total_opcodes > 0 else 0
                                )
                                for opcode_name, count in opcode_counts.items():
                                    features[f"opcode_{opcode_name}"] = count
                                features["has_inner_pickle"] = True
                                features["container_type"] = "7z"
                                # Scoped GLOBAL-pair classification on the
                                # inner pickle's disassembly (same rules as
                                # the loose, zip and tar paths).
                                try:
                                    _apply_global_pair_features(features, disassembly)
                                except Exception:
                                    pass
                                return features
                            except Exception:
                                # Minimal nested inner pickle signal if disassembly failed
                                try:
                                    features["has_inner_pickle"] = True
                                    features["container_type"] = "zip:nested"
                                    if b'__reduce__' in inner or b'__setstate__' in inner:
                                        features["has_functions"] = True
                                    if b'import' in inner or b'os.system' in inner or b'subprocess' in inner:
                                        features["has_modules"] = True
                                    # EOP fail-closed: the inner pickle exists
                                    # but no complete parse was possible; mark
                                    # it like the zip path does.
                                    prefix_ops, _f = self._genops_prefix(inner)
                                    if prefix_ops or inner[:1] == b"\x80":
                                        features["pickle_parse_error"] = True
                                        features["pickle_prefix_dangerous_globals"] = (
                                            self._prefix_dangerous_globals(prefix_ops)
                                            + _raw_dangerous_global_scan(inner)
                                        )
                                except Exception:
                                    pass
                                return features
            except Exception as z7e:
                logger.debug(f"7z pickle fallback failed: {z7e}")

            # TAR / TAR.GZ support (joblib and packaging often use tarballs)
            try:
                import tarfile
                from io import BytesIO
                # Heuristic: tarfile.is_tarfile expects a file path; try stream open
                # We'll attempt to open regardless; tarfile will raise if not tar
                stream = BytesIO(data)
                try:
                    stream.seek(0)
                    if not getattr(self.config, 'enable_tar_scanning', True):
                        raise Exception('tar scanning disabled by config')
                    with tarfile.open(fileobj=stream, mode='r:*') as tf:
                        for member in tf.getmembers():
                            if not member.isfile():
                                continue
                            name = member.name
                            if not (name.endswith('.pkl') or name.endswith('.pickle')):
                                continue
                            try:
                                extracted = tf.extractfile(member)
                                if not extracted:
                                    continue
                                inner = extracted.read()
                                try:
                                    disassembly = list(pickletools.genops(inner))
                                except Exception:
                                    best_inner = []
                                    for magic2 in (b"\x80\x05", b"\x80\x04", b"\x80\x03", b"\x80\x02", b"\x80\x01", b"\x80\x00"):
                                        s2 = 0
                                        while True:
                                            j = inner.find(magic2, s2)
                                            if j == -1:
                                                break
                                            s2 = j + 1
                                            try:
                                                alt2 = list(pickletools.genops(inner[j:]))
                                                if len(alt2) > len(best_inner):
                                                    best_inner = alt2
                                            except Exception:
                                                continue
                                    if best_inner:
                                        disassembly = best_inner
                                    else:
                                        raise
                                opcode_counts = Counter()
                                suspicious_opcodes = set(self.config.suspicious_opcodes)
                                total_opcodes = 0
                                suspicious_opcode_count = 0
                                for opcode, arg, pos in disassembly:
                                    opcode_counts[opcode.name] += 1
                                    total_opcodes += 1
                                    if opcode.name in suspicious_opcodes:
                                        suspicious_opcode_count += 1
                                features["opcode_count"] = total_opcodes
                                features["suspicious_opcode_count"] = suspicious_opcode_count
                                features["suspicious_opcode_ratio"] = (
                                    suspicious_opcode_count / total_opcodes if total_opcodes > 0 else 0
                                )
                                for opcode_name, count in opcode_counts.items():
                                    features[f"opcode_{opcode_name}"] = count
                                features["has_inner_pickle"] = True
                                features["container_type"] = "tar"
                                # Scoped GLOBAL-pair classification on the
                                # inner pickle's disassembly (same rules as
                                # the loose and zip paths).
                                try:
                                    _apply_global_pair_features(features, disassembly)
                                except Exception:
                                    pass
                                return features
                            except Exception:
                                continue
                except Exception:
                    pass
            except Exception as tare:
                logger.debug(f"TAR pickle fallback failed: {tare}")

            # EOP fail-closed for headerless pickles (protocol 0 streams
            # are textual and carry no \x80 protocol magic): the prefix
            # parsed before the fault is still executed by pickle.load,
            # so never fall through with default (benign-leaning)
            # features on data that partially parsed as pickle opcodes.
            if "opcode_count" not in features:
                prefix_ops, prefix_faulted = self._genops_prefix(data)
                if prefix_faulted and prefix_ops and len(prefix_ops) >= 3:
                    features["pickle_parse_error"] = True
                    features["pickle_prefix_dangerous_globals"] = (
                        self._prefix_dangerous_globals(prefix_ops)
                    )

            # Default values if all parsing attempts fail
            features["opcode_count"] = 0
            features["suspicious_opcode_count"] = 0
            features["suspicious_opcode_ratio"] = 0

        return features

    def _extract_framework_signatures(self, data: bytes) -> Dict[str, Any]:
        features: Dict[str, Any] = {}
        lower = data.lower()
        is_torch = (b"torch" in lower) or (b"pytorch" in lower) or (b"pyTorch" in data)
        features["is_torch_artifact"] = bool(is_torch)
        has_torch_exec = any(s in lower for s in [b"os.system", b"subprocess", b"/bin/sh", b"bash -c"]) and is_torch
        features["has_suspicious_torch_strings"] = bool(has_torch_exec)
        return features

    def _extract_indirection_strings(self, data: bytes) -> Dict[str, Any]:
        """
        Detect common indirection patterns used to evade simple string/opcode checks,
        such as eval("__import__('os').system"), getattr(__import__('os'), 'system').
        """
        try:
            lower = data.lower()
        except Exception:
            lower = data

        # Unicode normalization and confusable mapping (basic): strip zero-width and map to ASCII skeleton
        norm_hits = 0
        try:
            import unicodedata
            import re
            text = data.decode('utf-8', errors='ignore')
            # Remove zero-width characters
            text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f]", "", text)
            text_norm = unicodedata.normalize('NFKC', text).lower()
            # Confusable replacements (minimal set)
            conf_map = {
                '\u0455': 's',  # Cyrillic small letter dze/Es -> s
                '\u0131': 'i',  # dotless i
            }
            for k, v in conf_map.items():
                text_norm = text_norm.replace(k, v)
            # Word-boundary matching on separator-preserving text. Bare
            # substring matching false-positives on ordinary words: every
            # "loss"/"epoch" key contains "os", "evaluation" contains
            # "eval", "important" contains "import". Only the distinctive
            # multi-letter tokens also get a letters-only skeleton match
            # (subprocess/getattr never occur inside benign words).
            sep_text = re.sub(r"[^a-z]+", " ", text_norm)
            letters_only = re.sub(r"[^a-z]", "", text_norm)
            boundary_tokens = ("os", "system", "import", "eval")
            for tok in boundary_tokens:
                if re.search(r"\b" + tok + r"\b", sep_text):
                    norm_hits += 1
            for tok in ("subprocess", "getattr"):
                if tok in sep_text.split() or tok in letters_only:
                    norm_hits += 1
        except Exception:
            pass

        indicators = {
            "has_eval_string": b"eval(" in lower,
            "has_dynamic_import_string": b"__import__(" in lower,
            "has_getattr_import_string": b"getattr(__import__(" in lower,
        }
        indicators["has_indirection_strings"] = any(indicators.values())
        indicators["normalized_token_hits"] = norm_hits
        indicators["has_normalized_suspicious_any"] = norm_hits > 0
        indicators["has_normalized_multiple_tokens"] = norm_hits >= 2
        return indicators

    def _extract_obfuscation_signatures(self, data: bytes) -> Dict[str, Any]:
        features: Dict[str, Any] = {}
        try:
            lower = data.lower()
        except Exception:
            lower = data

        # builtins.* indicators
        builtins_patterns = [
            b"builtins.eval",
            b"builtins.getattr",
            b"builtins.__import__",
            b"__builtins__",
        ]
        features["has_builtins_indicators"] = any(p in lower for p in builtins_patterns)

        # base64 encodings of suspicious tokens
        suspicious_tokens = [
            b"os", b"subprocess", b"system", b"popen", b"eval", b"__import__", b"getattr",
        ]
        import base64
        base64_hits = 0
        for tok in suspicious_tokens:
            try:
                b64 = base64.b64encode(tok)
            except Exception:
                continue
            if b64 in data or b64.lower() in data:
                base64_hits += 1
        features["base64_suspicious_hits"] = base64_hits
        features["has_base64_suspicious_any"] = base64_hits > 0
        # Strong if multiple tokens encoded
        features["has_base64_multiple_tokens"] = base64_hits >= 2
        
        # Normalized string heuristics: word-boundary matching on
        # separator-preserving text. Bare substring matching false-positives
        # on ordinary words ("loss" contains "os", "evaluation" contains
        # "eval", "important" contains "import"); only the distinctive
        # subprocess/getattr tokens also get a letters-only skeleton match.
        try:
            import re
            import unicodedata
            try:
                text = data.decode('utf-8', errors='ignore')
            except Exception:
                text = ''
            # Remove zero-width characters
            text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f]", "", text)
            # Unicode normalization
            text_norm = unicodedata.normalize('NFKC', text).lower()
            # Confusable replacements (minimal set)
            conf_map = {
                '\u0455': 's',  # Cyrillic small letter dze/Es -> s
                '\u0131': 'i',  # dotless i
            }
            for k, v in conf_map.items():
                text_norm = text_norm.replace(k, v)
            sep_text = re.sub(r"[^a-z]+", " ", text_norm)
            letters_only = re.sub(r"[^a-z]", "", text_norm)
            norm_hits = 0
            for tok in ("os", "system", "popen", "eval", "import"):
                if re.search(r"\b" + tok + r"\b", sep_text):
                    norm_hits += 1
            for tok in ("subprocess", "getattr"):
                if tok in sep_text.split() or tok in letters_only:
                    norm_hits += 1
            features["normalized_token_hits"] = norm_hits
            features["has_normalized_suspicious_any"] = norm_hits > 0
            features["has_normalized_multiple_tokens"] = norm_hits >= 2
        except Exception:
            features["normalized_token_hits"] = 0
            features["has_normalized_suspicious_any"] = False
            features["has_normalized_multiple_tokens"] = False
        return features

    def _extract_evasion_indicators(self, data: bytes) -> Dict[str, Any]:
        features: Dict[str, Any] = {}
        lower = data.lower() if isinstance(data, (bytes, bytearray)) else b""
        # pip install patterns (CVE-2025-1716 style)
        features["has_pip_main_call"] = (b"pip.main(" in lower) or (b"pip._internal" in lower)
        features["has_pip_install_string"] = (b"pip install" in lower) or (b"-m pip install" in lower)
        # marshal-based payload hints
        features["has_marshal_usage"] = (b"marshal" in lower and (b"loads" in lower or b"load" in lower))
        # joblib artifacts
        features["is_joblib_artifact"] = (b"joblib" in lower) or (b"numpy.core.multiarray" in lower)
        # Broken pickle structure hints
        features["has_broken_pickle_hints"] = (b"PROTO" not in lower and b"FRAME" not in lower and b"STOP" not in lower and len(data) > 0)
        return features

    def _extract_structural_features(self, data: bytes) -> Dict[str, Any]:
        features = {"max_depth": 0, "object_count": 0, "has_modules": False, "has_functions": False}
        try:
            # This part would typically involve a more robust parser or AST analysis
            # For a mock, we can look for common indicators
            if b'__reduce__' in data or b'__setstate__' in data:
                features["has_functions"] = True
            if b'import' in data or b'os.system' in data or b'subprocess' in data:
                features["has_modules"] = True
            
            # Simple heuristic for max_depth and object_count
            # This is a very basic approximation and might not be accurate for complex pickles
            features["object_count"] = data.count(b'(') + data.count(b'[') + data.count(b'{')
            features["max_depth"] = max(0, data.count(b'(') - data.count(b')')) # Very rough estimate

        except Exception as e:
            logger.debug(f"Error extracting structural features: {e}")
        return features

    def _extract_byte_features(self, data: bytes) -> Dict[str, Any]:
        features = {}
        total_bytes = len(data)
        if total_bytes == 0:
            features["entropy"] = 0.0
            features["printable_ratio"] = 0.0
            features["null_byte_ratio"] = 0.0
            features["high_bit_ratio"] = 0.0
            features["byte_diversity"] = 0.0
            return features

        # Entropy
        import math
        counts = Counter(data)
        entropy = 0.0
        for count in counts.values():
            p = count / total_bytes
            # Guard against log2(0) if any rounding issues
            if p > 0.0:
                entropy -= p * math.log2(p)
        features["entropy"] = entropy

        # Printable characters ratio
        printable_chars = sum(1 for byte in data if 32 <= byte <= 126)
        features["printable_ratio"] = printable_chars / total_bytes

        # Null byte ratio
        null_bytes = data.count(0)
        features["null_byte_ratio"] = null_bytes / total_bytes

        # High bit characters ratio (bytes > 127)
        high_bit_chars = sum(1 for byte in data if byte > 127)
        features["high_bit_ratio"] = high_bit_chars / total_bytes

        # Byte diversity
        features["byte_diversity"] = len(counts) / 256.0

        return features

    def _calculate_compression_ratio(self, data: bytes) -> float:
        import zlib
        if not data:
            return 0.0
        compressed_data = zlib.compress(data)
        return len(compressed_data) / len(data)



