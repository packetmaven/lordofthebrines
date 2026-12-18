"""
PyInstaller archive triage for LordofTheBrines.

PyInstaller turns a Python script into a standalone executable by
appending a CArchive (keyed by the "MEI" cookie) to a PE or ELF binary.
Kaspersky's December 2026 pickle-attack writeup documented malware
delivered exactly this way: a packaged "game" or "utility" whose bundled
`cs.pyc` bytecode loaded a base64-encoded pickle, and the pickle
carried a shellcode loader that downloaded and executed a payload from
a raw IP. The pickle bytes never appear at the file surface; they sit
inside a zlib-compressed archive member.

This module walks the CArchive table of contents statically, cookie
parse, TOC entries, zlib decompression of members (bounded), and runs
the existing detectors over the extracted content: base64-pickle loader
patterns, embedded dangerous pickle streams, base64-encoded native
executables, and full Python source rules for plain-script members. PYZ
sub-archives are noted but not unpacked (their table of contents is
marshal data, which is unsafe to deserialize from untrusted input).
Clean PyInstaller archives return an explicit benign verdict instead of
falling into binary blob heuristics.

Static, execution-free analysis only: zlib decompresses bytes, nothing
is imported or run.

Reference:
    https://securelist.com/python-pickle-exploitation/122317/
"""

import logging
import struct
import zlib
from typing import Any, Dict, List, Optional, Tuple

import embedded_payload
import py_source_analyzer
from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.pyinstaller_triage")

MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"

_MAX_MEMBERS = 256
_MAX_MEMBER_BYTES = 32 * 1024 * 1024
# Entry types we extract and analyze ('s' script source, 'm'/'M' bytecode
# modules, 'b' binaries, 'x' data). 'z'/'Z' (PYZ sub-archives) are
# skipped: their TOC is marshal data, which is unsafe to deserialize
# from untrusted input. Stored as ord() ints; struct unpack yields a
# length-1 bytes object whose [0] is the int code.
_ANALYZED_TYPES = frozenset(b"smMbx")


def find_cookie(data: bytes) -> Optional[Tuple[int, int, int]]:
    """
    Locate the PyInstaller CArchive cookie. Returns
    (package_start, toc_offset_relative_to_package_start, toc_len)
    or None when this is not a PyInstaller archive.
    """
    if len(data) < 24 + 8:
        return None
    # Newer format first (88-byte cookie with pylibname), then old 24-byte.
    for cookie_len, fmt in ((88, "!8sIIii64s"), (24, "!8sIIii")):
        if len(data) < cookie_len:
            continue
        pos = len(data) - cookie_len
        try:
            fields = struct.unpack_from(fmt, data, pos)
        except struct.error:
            continue
        if fields[0] != MEI_MAGIC:
            continue
        lengthofPackage, toc, tocLen = fields[1], fields[2], fields[3]
        if not (0 < lengthofPackage <= len(data)) or not (0 < tocLen <= len(data)):
            continue
        pkg_start = pos - lengthofPackage
        if pkg_start < 0 or toc + tocLen > lengthofPackage:
            continue
        return pkg_start, toc, tocLen
    return None


def iter_members(data: bytes):
    """
    Yield (name, type_char, member_bytes) for each CArchive TOC entry we
    can extract. Compressed members are zlib-decompressed, bounded.
    """
    parsed = find_cookie(data)
    if parsed is None:
        return
    pkg_start, toc_off, toc_len = parsed
    toc = data[pkg_start + toc_off : pkg_start + toc_off + toc_len]
    pos = 0
    count = 0
    while pos + 18 <= len(toc) and count < _MAX_MEMBERS:
        try:
            entry_size, entry_pos, csize, usize, cflag, etype = struct.unpack_from(
                "!iIIIBc", toc, pos
            )
        except struct.error:
            return
        if entry_size < 18 or pos + entry_size > len(toc):
            return
        name = toc[pos + 18 : pos + entry_size - 1]
        try:
            name = name.decode("utf-8", errors="replace")
        except Exception:
            name = repr(name)
        pos += entry_size
        count += 1
        if etype[0] not in _ANALYZED_TYPES or not (0 < csize <= _MAX_MEMBER_BYTES):
            continue
        start = pkg_start + entry_pos
        if start < 0 or start + csize > len(data):
            continue
        blob = data[start : start + csize]
        if cflag:
            try:
                if usize > _MAX_MEMBER_BYTES:
                    continue
                blob = zlib.decompress(blob)
            except Exception:
                continue
        if len(blob) > _MAX_MEMBER_BYTES:
            continue
        yield name, etype.decode("latin-1"), blob


def _dangerous_pickle_in_member(blob: bytes) -> Optional[str]:
    """
    Detect an embedded pickle stream with dangerous globals inside a
    member (the Kaspersky shellcode-loader chain: pickle bytes carried
    inside bytecode/source members).
    """
    import pickletools

    for magic in (b"\x80\x05", b"\x80\x04", b"\x80\x03", b"\x80\x02"):
        idx = blob.find(magic)
        while idx != -1:
            ops = []
            try:
                for op in pickletools.genops(blob[idx:]):
                    ops.append(op)
                    if len(ops) > 512:
                        break
                else:
                    # complete parse at this offset
                    from extractor import _DANGEROUS_GLOBAL_RE

                    for opcode, arg, _pos in ops:
                        if arg is None:
                            continue
                        if isinstance(arg, (str, bytes)) and _DANGEROUS_GLOBAL_RE.search(str(arg)):
                            return f"embedded pickle with dangerous global {str(arg)[:40]!r}"
            except Exception:
                pass
            idx = blob.find(magic, idx + 1)
            if idx == -1:
                break
    return None


def analyze_member(name: str, etype: str, blob: bytes) -> List[str]:
    """Run member-level checks; returns a list of finding strings."""
    findings: List[str] = []

    # Kaspersky pattern: bytecode/source member that base64-decodes and
    # pickle-loads (the constants carry the strings even in .pyc).
    if b"b64decode" in blob and b"pickle" in blob and b"loads" in blob:
        findings.append(f"member '{name}' base64-decodes and pickle-loads a payload")

    danger = _dangerous_pickle_in_member(blob)
    if danger:
        findings.append(f"member '{name}' contains an {danger}")

    # Base64-embedded native executables inside members.
    try:
        if embedded_payload.find_embedded_executables(blob):
            findings.append(f"member '{name}' embeds a base64-encoded native executable")
    except Exception:
        pass

    # Plain source members get the full Python rule packs.
    if etype == "s":
        try:
            report = py_source_analyzer.analyze_text(blob.decode("utf-8", errors="replace"))
            if report["is_malicious"]:
                findings.append(
                    "member '%s' is malicious Python source (%s)"
                    % (name, ", ".join(r for r, _ in report["matched_rules"][:4]))
                )
        except Exception:
            pass
    return findings


def route_bytes(data: bytes, file_name: str, config: Optional[Config] = None) -> Optional[DetectionResult]:
    """
    Magic-gated router (the MEI cookie is highly specific). Returns a
    verdict for PyInstaller executables: malicious when any extracted
    member trips the detectors, explicit benign for clean archives.
    None for anything that is not a PyInstaller CArchive.
    """
    if data.find(MEI_MAGIC) == -1:
        return None
    if find_cookie(data) is None:
        return None

    findings: List[str] = []
    members_scanned = 0
    for name, etype, blob in iter_members(data):
        members_scanned += 1
        findings.extend(analyze_member(name, etype, blob))

    if findings:
        return DetectionResult(
            file=file_name,
            is_malicious=True,
            confidence=0.95,
            threat_type="Malicious payload inside PyInstaller archive",
            explanation="PyInstaller archive member analysis: " + "; ".join(findings[:6]),
            feature_importances={},
            features={
                "pyinstaller_archive": True,
                "pyinstaller_members_scanned": members_scanned,
                "pyinstaller_findings": findings[:20],
            },
        )
    if members_scanned == 0:
        # A real PyInstaller archive always carries TOC members; a cookie
        # that parses but yields nothing means a tampered or non-standard
        # archive; fail closed to review rather than benign.
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.50,
            threat_type="Benign",
            explanation=(
                "PyInstaller cookie present but no TOC members could be extracted "
                "(tampered or non-standard archive); treat as untrusted and review manually."
            ),
            feature_importances={},
            features={"pyinstaller_archive": True, "pyinstaller_members_scanned": 0},
        )
    return DetectionResult(
        file=file_name,
        is_malicious=False,
        confidence=0.90,
        threat_type="Benign",
        explanation=(
            "PyInstaller archive; extracted members carry no pickle-loader, "
            "embedded-pickle or native-payload indicators (PYZ sub-archives are not unpacked)."
        ),
        feature_importances={},
        features={"pyinstaller_archive": True, "pyinstaller_members_scanned": members_scanned},
    )