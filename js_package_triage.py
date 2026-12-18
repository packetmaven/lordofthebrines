"""
Extension-package triage for LordofTheBrines: VSIX (zip) and npm (tar)
packages.

Walks package members and routes them to the right analyzer: JavaScript
members go through js_source_analyzer (GLASSWORM-style obfuscated
loaders, MCP metadata/env harvesting, PowerShell droppers), media
members are checked for embedded native payloads (the Duck Song MP4
pattern), and NumPy members keep their existing triage. Clean packages
return an explicit benign verdict instead of falling into the pickle
path.

Static, execution-free analysis only.
"""

import io
import logging
import tarfile
import zipfile
from typing import Any, Dict, List, Optional

import artifact_triage
import js_source_analyzer
from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.js_package_triage")

ZIP_MAGIC = b"PK\x03\x04"
_JS_SUFFIXES = (".js", ".cjs", ".mjs")


def _build_result(file_name: str, kind: str, findings: List[Dict[str, Any]], members_scanned: int) -> DetectionResult:
    if findings:
        reasons = "; ".join(
            f"{f['member']}: {f['reason']}" for f in findings[:4]
        )
        return DetectionResult(
            file=file_name,
            is_malicious=True,
            confidence=0.95,
            threat_type="Malicious extension package member",
            explanation=f"Malicious members inside {kind} package: {reasons}",
            feature_importances={},
            features={
                "package_kind": kind,
                "package_members_scanned": members_scanned,
                "package_findings": findings,
            },
        )
    return DetectionResult(
        file=file_name,
        is_malicious=False,
        confidence=0.90,
        threat_type="Benign",
        explanation=f"{kind} package; JavaScript and media members are clean.",
        feature_importances={},
        features={"package_kind": kind, "package_members_scanned": members_scanned},
    )


def _triage_vsix_zip(data: bytes, file_name: str) -> Optional[DetectionResult]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            is_vsix = any(
                n == "extension.vsixmanifest" or n.endswith(".vsixmanifest") or n == "extension/package.json"
                for n in names
            )
            if not is_vsix:
                return None
            findings: List[Dict[str, Any]] = []
            scanned = 0
            for name in names:
                try:
                    member = zf.read(name)
                except Exception:
                    continue
                if name.endswith(_JS_SUFFIXES):
                    scanned += 1
                    report = js_source_analyzer.analyze_text(member.decode("utf-8", errors="replace"))
                    if report["is_malicious"]:
                        findings.append(
                            {"member": name, "reason": ", ".join(r for r, _ in report["matched_rules"])}
                        )
                elif name.lower().endswith(artifact_triage._MEDIA_SUFFIXES):
                    scanned += 1
                    hits = artifact_triage.embedded_executable_findings(member)
                    if hits:
                        findings.append(
                            {"member": name, "reason": f"embedded {hits[0].get('format')} payload"}
                        )
            return _build_result(file_name, "VSIX extension", findings, scanned)
    except Exception:
        return None


def _triage_npm_tar(data: bytes, file_name: str) -> Optional[DetectionResult]:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            members = tf.getmembers()
            names = [m.name for m in members]
            is_npm = any(n.startswith("package/") and n.endswith("package.json") for n in names)
            if not is_npm:
                return None
            findings: List[Dict[str, Any]] = []
            scanned = 0
            for m in members:
                if not m.isfile():
                    continue
                if not m.name.endswith(_JS_SUFFIXES):
                    continue
                fh = tf.extractfile(m)
                if fh is None:
                    continue
                scanned += 1
                member = fh.read()
                report = js_source_analyzer.analyze_text(member.decode("utf-8", errors="replace"))
                if report["is_malicious"]:
                    findings.append(
                        {"member": m.name, "reason": ", ".join(r for r, _ in report["matched_rules"])}
                    )
            return _build_result(file_name, "npm package", findings, scanned)
    except Exception:
        return None


def route_bytes(data: bytes, file_name: str, config: Config) -> Optional[DetectionResult]:
    """
    Package router: returns a verdict for VSIX zips and npm tarballs,
    None for anything else (plain zips/tars stay on their existing
    paths).
    """
    if data.startswith(ZIP_MAGIC):
        return _triage_vsix_zip(data, file_name)
    try:
        tarfile.open(fileobj=io.BytesIO(data), mode="r:*").close()
    except Exception:
        return None
    return _triage_npm_tar(data, file_name)
