"""
NumPy container triage for LordofTheBrines.

Detects native-executable payloads hidden inside .npy / .npz files,
including single-byte-XOR-wrapped builds. This closes the gap exposed by
the "fake tensors" campaign documented by Knostic (Dec 2026), where a
Hugging Face model repository stored XOR-wrapped builds of a Linux GPU
miner as NumPy files and loaded them from Kaggle notebooks via ctypes.

Detection is deterministic and static only: we parse the .npy header,
sweep the payload with all 256 single-byte XOR keys, and look for
executable-image magic bytes (ELF, Mach-O) plus ELF class/data sanity
checks. Nothing is ever executed or imported.

Reference:
    https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle
"""

import ast
import hashlib
import io
import logging
import re
import struct
import tarfile
import zipfile
from typing import Any, Dict, List, Optional

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.npy_triage")

NPY_MAGIC = b"\x93NUMPY"
ZIP_MAGIC = b"PK\x03\x04"

# Magics that indicate a native executable image. ELF and Mach-O are
# 4-byte magics validated against header fields; PE is the 2-byte "MZ"
# magic, which is only accepted when the full PE signature check passes
# (see _looks_like_pe).
SWEEP_MAGICS: Dict[bytes, str] = {
    b"\x7fELF": "ELF",
    b"\xfe\xed\xfa\xce": "Mach-O (32-bit LE)",
    b"\xfe\xed\xfa\xcf": "Mach-O (64-bit LE)",
    b"\xce\xfa\xed\xfe": "Mach-O (32-bit BE)",
    b"\xcf\xfa\xed\xfe": "Mach-O (64-bit BE)",
    b"\xca\xfe\xba\xbe": "Mach-O (fat binary)",
    b"MZ": "PE",
}

# Precomputed single-byte XOR translation tables (C-speed via bytes.translate).
_XOR_TABLES = {key: bytes((i ^ key) & 0xFF for i in range(256)) for key in range(256)}

DEFAULT_SWEEP_WINDOW = 8192
DEFAULT_MIN_PAYLOAD = 512
DEFAULT_CONFIDENCE = 0.97


def _xor(data: bytes, key: int) -> bytes:
    """XOR every byte of data with a single-byte key (fast translate)."""
    return data.translate(_XOR_TABLES[key])


def parse_npy_header(data: bytes) -> Optional[Dict[str, Any]]:
    """
    Parse the header of a NumPy .npy file.

    Returns a dict with the parsed header dict, payload offset, dtype
    description and shape, or None if this is not a parseable .npy file.
    """
    if not data.startswith(NPY_MAGIC) or len(data) < 10:
        return None
    try:
        major = data[6]
        if major == 1:
            header_len = struct.unpack("<H", data[8:10])[0]
            header_start, offset = 10, 10 + header_len
        elif major == 2:
            header_len = struct.unpack("<I", data[8:12])[0]
            header_start, offset = 12, 12 + header_len
        else:
            return None
        raw_header = data[header_start:offset].decode("latin-1")
        header = ast.literal_eval(raw_header.strip())
    except Exception:
        return None
    if not isinstance(header, dict):
        return None
    return {
        "header": header,
        "payload_offset": offset,
        "dtype": header.get("descr"),
        "shape": header.get("shape"),
        "fortran_order": header.get("fortran_order"),
    }


def _looks_like_elf(decoded: bytes, idx: int) -> bool:
    """Validate ELF class and data-encoding bytes to cut false positives."""
    if decoded[idx : idx + 4] != b"\x7fELF":
        return False
    if idx + 6 > len(decoded):
        return False
    elf_class = decoded[idx + 4]
    elf_data = decoded[idx + 5]
    return elf_class in (1, 2) and elf_data in (1, 2)


# Known Mach-O cputypes (mach/machine.h): VAX, MC680x0, x86, MC98000,
# HPPA, ARM, MC88000, SPARC, I860, ALPHA, POWERPC, plus the ABI64
# variants x86_64 / arm64 and the ILP32 arm64_32.
_MACHO_KNOWN_CPUTYPES = {
    0x1, 0x6, 0x7, 0x8, 0xA, 0xB, 0xD, 0xE, 0xF, 0x10, 0x12,
    0x01000007, 0x0100000C, 0x0200000C,
}
# Mach-O filetypes: MH_OBJECT .. MH_FILESET.
_MACHO_MIN_FILETYPE = 1
_MACHO_MAX_FILETYPE = 12
# Fat binaries: plausible bounds on the architecture count. Note that the
# fat magic (0xCAFEBABE) is identical to the Java class-file magic, where
# the following bytes encode a class format version (>= 45). Real universal
# binaries carry at most a handful of slices, so an upper bound of 16
# accepts every real fat binary while excluding every Java class file.
_FAT_MIN_ARCHS = 1
_FAT_MAX_ARCHS = 16


def _looks_like_pe(decoded: bytes, idx: int) -> bool:
    """
    Validate a PE ("MZ") hit: read e_lfanew at 0x3C and require the
    "PE\\0\\0" signature there. Two-byte MZ magic alone would produce
    false positives on arbitrary array data, so the signature check is
    mandatory.
    """
    if decoded[idx : idx + 2] != b"MZ":
        return False
    if idx + 0x40 > len(decoded):
        return False
    e_lfanew = struct.unpack_from("<I", decoded, idx + 0x3C)[0]
    if not (0 < e_lfanew <= 0x1000):
        return False
    if idx + e_lfanew + 4 > len(decoded):
        return False
    return decoded[idx + e_lfanew : idx + e_lfanew + 4] == b"PE\x00\x00"


def _looks_like_macho(decoded: bytes, idx: int, magic: bytes) -> bool:
    """
    Validate Mach-O header fields to cut false positives: cputype must
    be a known architecture and filetype must be in the MH_* range.
    Fat binaries validate the architecture count instead.
    """
    if decoded[idx : idx + 4] != magic:
        return False
    big_endian = magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
    fmt = ">" if big_endian else "<"
    if magic == b"\xca\xfe\xba\xbe":
        if idx + 8 > len(decoded):
            return False
        nfat_archs = struct.unpack_from(fmt + "I", decoded, idx + 4)[0]
        return _FAT_MIN_ARCHS <= nfat_archs <= _FAT_MAX_ARCHS
    if idx + 16 > len(decoded):
        return False
    cputype = struct.unpack_from(fmt + "I", decoded, idx + 4)[0]
    filetype = struct.unpack_from(fmt + "I", decoded, idx + 12)[0]
    return (
        cputype in _MACHO_KNOWN_CPUTYPES
        and _MACHO_MIN_FILETYPE <= filetype <= _MACHO_MAX_FILETYPE
    )


def xor_sweep_for_executable(
    payload: bytes,
    sweep_window: int = DEFAULT_SWEEP_WINDOW,
    min_payload: int = DEFAULT_MIN_PAYLOAD,
) -> List[Dict[str, Any]]:
    """
    Sweep a byte payload with all 256 single-byte XOR keys looking for
    native-executable magic bytes. ELF hits are validated against class
    and data-encoding bytes; Mach-O hits against cputype and filetype;
    fat binaries against the architecture count. Returns a list of hit
    dicts with the key, format name, offset and decoded SHA-256 of the
    full payload.
    """
    hits: List[Dict[str, Any]] = []
    if len(payload) < min_payload:
        return hits
    window = payload[:sweep_window]
    seen = set()
    for key in range(256):
        decoded = _xor(window, key)
        for magic, name in SWEEP_MAGICS.items():
            idx = decoded.find(magic)
            if idx < 0:
                continue
            # Validate header fields so random data does not fire the sweep.
            if name == "ELF":
                if not _looks_like_elf(decoded, idx):
                    continue
            elif name.startswith("Mach-O"):
                if not _looks_like_macho(decoded, idx, magic):
                    continue
            elif name == "PE":
                if not _looks_like_pe(decoded, idx):
                    continue
            tag = (key, name, idx)
            if tag in seen:
                continue
            seen.add(tag)
            full = _xor(payload, key) if key else payload
            hits.append(
                {
                    "xor_key": key,
                    "format": name,
                    "offset_in_payload": idx,
                    "decoded_length": len(payload),
                    "decoded_sha256": hashlib.sha256(full).hexdigest(),
                    "decoded_magic_hex": full[idx : idx + 4].hex(),
                }
            )
    return hits


def repeating_key_xor_sweep(
    payload: bytes,
    min_payload: int = DEFAULT_MIN_PAYLOAD,
) -> List[Dict[str, Any]]:
    """
    Sweep a payload with short repeating-key XOR (2- and 4-byte keys)
    looking for a native-executable header at the START of the payload.
    Observed campaigns place the encrypted executable at payload offset
    zero (the whole array is the ciphertext), so this sweep is restricted
    to offset 0; that also keeps false-positive probability negligible,
    because a 4-byte repeating key can always map the first four bytes
    onto any magic and the verdict rests on deeper header validation
    (ELF class/data/e_type, Mach-O cputype/filetype).
    """
    hits: List[Dict[str, Any]] = []
    if len(payload) < min_payload:
        return hits
    for magic, name in SWEEP_MAGICS.items():
        if len(magic) < 4:
            continue  # PE ("MZ", 2 bytes) is only swept single-byte.
        for klen in (2, 4):
            if len(payload) < klen:
                continue
            key = bytes(a ^ b for a, b in zip(payload[:klen], magic[:klen]))
            head_len = min(64, len(payload))
            dec = bytes(payload[i] ^ key[i % klen] for i in range(head_len))
            if dec[: len(magic)] != magic:
                continue
            if name == "ELF":
                if not _looks_like_elf(dec, 0):
                    continue
                if head_len < 18:
                    continue
                e_type = struct.unpack_from("<H", dec, 16)[0]
                if e_type not in (1, 2, 3):  # ET_REL, ET_EXEC, ET_DYN
                    continue
            elif name.startswith("Mach-O"):
                if not _looks_like_macho(dec, 0, magic):
                    continue
            full = bytes(payload[i] ^ key[i % klen] for i in range(len(payload)))
            hits.append(
                {
                    "xor_key": key.hex(),
                    "key_length": klen,
                    "format": name,
                    "offset_in_payload": 0,
                    "decoded_length": len(payload),
                    "decoded_sha256": hashlib.sha256(full).hexdigest(),
                    "decoded_magic_hex": full[:4].hex(),
                }
            )
    return hits


def triage_npy(data: bytes, container_name: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Triage a single .npy blob. Returns a finding dict when the array
    payload decodes to a native executable (plaintext or XOR-wrapped);
    returns None for ordinary tensor data.
    """
    parsed = parse_npy_header(data)
    if parsed is None:
        return None
    payload = data[parsed["payload_offset"] :]
    hits = xor_sweep_for_executable(payload) + repeating_key_xor_sweep(payload)
    if not hits:
        return None
    return {
        "container": container_name or "<npy>",
        "kind": "npy",
        "dtype": parsed["dtype"],
        "shape": parsed["shape"],
        "payload_offset": parsed["payload_offset"],
        "exec_hits": hits,
    }


def _iter_zip_npy_members(data: bytes):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for name in zf.namelist():
            if name.endswith(".npy"):
                yield name, zf.read(name)


def _triage_tar(data: bytes) -> Optional[Dict[str, Any]]:
    # tarfile.open on non-tar data raises ReadError, which doubles as the
    # format check (and stays compatible with Python 3.8, where
    # tarfile.is_tarfile does not accept file objects).
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile() or not member.name.endswith(".npy"):
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                finding = triage_npy(fh.read(), container_name=member.name)
                if finding:
                    finding["kind"] = "tar member"
                    return finding
    except Exception:
        return None
    return None


def triage_bytes(data: bytes) -> Optional[Dict[str, Any]]:
    """
    Top-level router for raw bytes. Returns a finding dict only when a
    native-executable payload is found inside a .npy file (loose, inside
    a .npz/.zip, or inside a tar archive); returns None otherwise so
    that pickle and archive-with-pickle scanning proceeds undisturbed.
    """
    if data.startswith(NPY_MAGIC):
        return triage_npy(data)
    if data.startswith(ZIP_MAGIC):
        for name, inner in _iter_zip_npy_members(data):
            finding = triage_npy(inner, container_name=name)
            if finding:
                finding["kind"] = "npz/zip member"
                return finding
        return None
    return _triage_tar(data)


def _expected_payload_bytes(dtype: Any, shape: Any) -> Optional[int]:
    """
    Byte length the header declares (shape product x itemsize) for simple
    dtypes, or None when the descriptor is structured/exotic and the size
    cannot be computed without NumPy. Pure string parsing only.
    """
    if not isinstance(dtype, str) or not isinstance(shape, (tuple, list)):
        return None
    d = dtype.strip()
    m = re.fullmatch(r"[<>|=]?[iufc](\d+)", d)
    if m:
        item = int(m.group(1))
    elif re.fullmatch(r"[<>|=]?b1?", d):
        item = 1
    else:
        m = re.fullmatch(r"[<>|=]?U(\d+)", d)
        if m:
            item = 4 * int(m.group(1))
        else:
            m = re.fullmatch(r"[<>|=]?[Sa](\d+)", d)
            if m:
                item = int(m.group(1))
            else:
                return None
    total = 1
    for dim in shape:
        if not isinstance(dim, int) or dim < 0:
            return None
        total *= dim
    return total * item


def _size_mismatch_result(
    parsed: Dict[str, Any],
    expected: int,
    actual: int,
    file_name: str,
) -> DetectionResult:
    """
    Review verdict for an .npy whose payload does not match the size the
    header declares. np.save output always matches exactly, so trailing
    bytes (an appended payload/stage) or a truncated file are structural
    anomalies. Fail closed to review rather than calling it clean.
    """
    trailing = actual > expected
    return DetectionResult(
        file=file_name,
        is_malicious=False,
        confidence=0.50,
        threat_type="Review",
        explanation=(
            "NumPy container payload is %s than the header declares "
            "(expected %d bytes, found %d): %s data. np.save output always "
            "matches exactly; treat as untrusted and review manually."
            % (
                "longer" if trailing else "shorter",
                expected,
                actual,
                "appended trailing" if trailing else "truncated",
            )
        ),
        feature_importances={},
        features={
            "npy_container": True,
            "npy_dtype": parsed.get("dtype"),
            "npy_shape": str(parsed.get("shape")),
            "npy_size_mismatch": True,
            "npy_trailing_data": bool(trailing),
            "npy_expected_payload_bytes": expected,
            "npy_actual_payload_bytes": actual,
        },
    )


def _clean_tensor_result(parsed: Dict[str, Any], file_name: str) -> DetectionResult:
    """Benign verdict for numeric .npy data that swept clean."""
    return DetectionResult(
        file=file_name,
        is_malicious=False,
        confidence=0.90,
        threat_type="Benign",
        explanation="NumPy tensor data; no native-executable payload found under any single-byte XOR key.",
        feature_importances={},
        features={
            "npy_container": True,
            "npy_dtype": parsed.get("dtype"),
            "npy_shape": str(parsed.get("shape")),
        },
    )


def route_bytes(data: bytes, file_name: str, config: Config) -> Optional[DetectionResult]:
    """
    Detector-facing routing for raw bytes. Returns a DetectionResult when
    the data is a .npy file (executable hit, or clean numeric tensor), or
    when a .npy member inside a .npz/zip/tar hides an executable payload.
    Returns None to fall through to the pickle path: non-NumPy data,
    unparseable headers, object-dtype .npy files (which embed pickle
    streams the pickle analyzer should inspect), and archives whose
    .npy members sweep clean.
    """
    if data.startswith(NPY_MAGIC):
        parsed = parse_npy_header(data)
        if parsed is None:
            return None
        dtype = str(parsed.get("dtype") or "")
        if dtype.startswith("|O"):
            # Object-dtype arrays serialize their payload as a pickle
            # stream; hand it to the pickle path for analysis.
            return None
        finding = triage_npy(data)
        if finding is not None:
            return build_result(finding, file_name, config)
        # Structural size check: np.save output always matches the header
        # exactly, so trailing (appended payload/stage) or truncated data
        # is an anomaly that must fail closed to review rather than clean.
        expected = _expected_payload_bytes(parsed.get("dtype"), parsed.get("shape"))
        if expected is not None:
            actual = len(data) - parsed["payload_offset"]
            if actual != expected:
                return _size_mismatch_result(parsed, expected, actual, file_name)
        return _clean_tensor_result(parsed, file_name)
    if data.startswith(ZIP_MAGIC):
        for name, inner in _iter_zip_npy_members(data):
            finding = triage_npy(inner, container_name=name)
            if finding:
                finding["kind"] = "npz/zip member"
                return build_result(finding, file_name, config)
        return None
    tar_finding = _triage_tar(data)
    if tar_finding is not None:
        return build_result(tar_finding, file_name, config)
    return None


def build_result(finding: Dict[str, Any], file_name: str, config: Config) -> DetectionResult:
    """
    Convert a triage finding into a DetectionResult. The verdict is
    deterministic: a data container that decodes to a native executable
    is treated as malicious with high confidence.
    """
    hits = finding.get("exec_hits") or []
    hit = hits[0] if hits else {}
    reasons = []
    for h in hits[:4]:
        raw_key = h.get("xor_key")
        if raw_key == 0:
            h_key = "plaintext"
        elif isinstance(raw_key, int):
            h_key = f"XOR key {raw_key}"
        else:
            h_key = f"repeating XOR key {raw_key} (len {h.get('key_length')})"
        reasons.append(
            f"{h.get('format')} image at payload offset {h.get('offset_in_payload')} under {h_key} "
            f"(decoded size {h.get('decoded_length')} bytes, sha256 {str(h.get('decoded_sha256'))[:12]}...)"
        )
    explanation = (
        f"NumPy container '{finding.get('container')}' ({finding.get('kind')}) holds a native "
        f"executable payload: " + "; ".join(reasons)
    )
    features: Dict[str, Any] = {
        "npy_container": True,
        "npy_container_name": finding.get("container"),
        "npy_kind": finding.get("kind"),
        "npy_dtype": finding.get("dtype"),
        "npy_shape": str(finding.get("shape")),
        "npy_exec_hit_count": len(hits),
        "npy_exec_hits": hits,
        "decoded_sha256": hit.get("decoded_sha256"),
        "container_type": finding.get("kind"),
    }
    return DetectionResult(
        file=file_name,
        is_malicious=True,
        confidence=DEFAULT_CONFIDENCE,
        threat_type="Native executable hidden in NumPy container",
        explanation=explanation,
        feature_importances={
            "npy_exec_hit_count": float(len(hits)),
            "npy_payload_offset": float(finding.get("payload_offset") or 0),
        },
        features=features,
    )
