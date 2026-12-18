"""
SARIF 2.1.0 output for LordofTheBrines scan results, compatible with
GitHub code scanning ingestion.

Static, execution-free analysis only.

The emitted subset follows the SARIF 2.1.0 core schema
(https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html):
one run, a tool driver with a rule catalog, and one result per
scanned file with a severity level (error / warning / note) and a
physical location. No timestamps are emitted so output stays
deterministic and testable.
"""

import os
from typing import Any, Dict

from result import DetectionResult

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
    "master/Schemata/sarif-schema-2.1.0.json"
)

TOOL_NAME = "LordofTheBrines"
TOOL_URI = "https://github.com/packetmaven/LordofTheBrines"

# Rule catalog: every result references exactly one rule id.
RULE_CATALOG = [
    ("LOTB001", "Malicious pickle: dangerous GLOBAL/REDUCE gadget chain"),
    ("LOTB002", "Pickle parse fault or unscannable container (EOP fail-closed)"),
    ("LOTB003", "Malicious or rigged model container (npy/gguf/safetensors/pyinstaller/artifact)"),
    ("LOTB004", "Template or agent-configuration poisoning"),
    ("LOTB005", "Malicious package or source-stage loader"),
    ("LOTB006", "Review tier: analysis error, unknown-module or unscannable file"),
    ("LOTB100", "Clean: no findings"),
]

_REVIEW_THREATS = ("review", "analysis error", "unknown")


def rule_for(result: DetectionResult) -> str:
    """
    Map a DetectionResult to one catalog rule id. Malicious verdicts
    split by detection surface; non-malicious verdicts split into the
    fail-closed parse-fault rule, the review rule and the clean rule.
    """
    feats = result.features or {}
    threat = (result.threat_type or "").lower()

    # Fail-closed shapes first: a parse fault or unscannable container
    # is the EOP/EDP family regardless of the final verdict tier.
    if feats.get("pickle_parse_error") or feats.get("zip_unscannable"):
        return "LOTB002"

    if result.is_malicious:
        if (
            "template" in threat
            or "workflow" in threat
            or "modelfile" in threat
            or "agent" in threat
            or "chat" in threat
            or feats.get("gguf_template_rules")
        ):
            return "LOTB004"
        if any(
            k in threat
            for k in (
                "gguf",
                "safetensors",
                "numpy",
                "pyinstaller",
                "media",
                "onnx",
                "tflite",
                "executable",
                "artifact",
                "miner",
                "extension package",
                "vsix",
                "npm",
            )
        ):
            return "LOTB003"
        if any(
            k in threat
            for k in (
                "package",
                "loader",
                "lure",
                "document",
                "javascript",
                "source",
                "workflow",
            )
        ):
            return "LOTB005"
        return "LOTB001"

    if (
        result.threat_type in ("Review", "Analysis Error")
        or any(t in threat for t in _REVIEW_THREATS)
        or (result.confidence >= 0.5 and result.threat_type != "Benign")
    ):
        return "LOTB006"
    return "LOTB100"


def _level_for(rule_id: str, result: DetectionResult) -> str:
    if result.is_malicious:
        return "error"
    if rule_id in ("LOTB002", "LOTB006"):
        # Fail-closed and review-tier findings render as warnings even
        # when the detector caps them at 0.50 under a Benign threat
        # type (the EOP review cap): a file the scanner could not fully
        # inspect must not display at the clean-file level.
        return "warning"
    return "note"


def build_sarif(results: Dict[str, DetectionResult]) -> Dict[str, Any]:
    """
    Build a SARIF 2.1.0 document from the CLI's
    {path: DetectionResult} map.
    """
    sarif_results = []
    for path, result in sorted(results.items()):
        uri = str(path).replace("\\", "/")
        confidence = float(result.confidence)
        message = "[confidence {0:.2f}] {1}".format(confidence, result.explanation or "")
        rule_id = rule_for(result)
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": _level_for(rule_id, result),
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri}
                        }
                    }
                ],
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "informationUri": TOOL_URI,
                        "rules": [
                            {
                                "id": rid,
                                "shortDescription": {"text": desc},
                            }
                            for rid, desc in RULE_CATALOG
                        ],
                    }
                },
                "results": sarif_results,
            }
        ],
    }
