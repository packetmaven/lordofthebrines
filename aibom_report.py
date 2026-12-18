"""
CycloneDX 1.6 AI Bill of Materials (AIBOM) output for LordofTheBrines
scan results.

Static, execution-free analysis only.

Mirrors the AIBOM fields commercial supply-chain products added in
December 2026 (model PURLs, sizes, per-component severity): one
CycloneDX component per scanned file with the scanner's verdict,
confidence, format and hashes as properties
(https://cyclonedx.org/docs/1.6/json/).
"""

import os
from typing import Any, Dict

from result import DetectionResult

# Extensions that identify a model artifact for purl purposes.
MODEL_EXTENSIONS = (
    ".pkl", ".bin", ".pt", ".pth", ".ckpt", ".gguf", ".safetensors",
    ".onnx", ".tflite", ".npy", ".npz", ".joblib",
)


def _verdict(result: DetectionResult) -> str:
    if result.is_malicious:
        return "malicious"
    threat = (result.threat_type or "").lower()
    if result.threat_type in ("Review", "Analysis Error") or "review" in threat or "analysis error" in threat:
        return "review"
    if result.confidence >= 0.5 and result.threat_type != "Benign":
        return "review"
    return "benign"


def _severity(result: DetectionResult) -> str:
    if result.is_malicious:
        return "critical"
    if _verdict(result) == "review" and 0.4 <= result.confidence <= 0.6:
        return "high"
    if _verdict(result) == "review":
        return "high"
    return "none"


def _format_label(result: DetectionResult, name: str) -> str:
    feats = result.features or {}
    container = feats.get("container_type")
    if isinstance(container, str) and container:
        return container
    if feats.get("gguf_container"):
        return "gguf"
    if feats.get("is_joblib_artifact"):
        return "joblib"
    if feats.get("weights_triage"):
        return "weights"
    _base, ext = os.path.splitext(name)
    return ext.lstrip(".") if ext else "unknown"


def build_aibom(results: Dict[str, DetectionResult], root: str = ".") -> Dict[str, Any]:
    """
    Build a CycloneDX 1.6 JSON document from the CLI's
    {path: DetectionResult} map. The root argument anchors relative
    component names.
    """
    components = []
    for path, result in sorted(results.items()):
        feats = result.features or {}
        name = os.path.basename(str(path))
        props = []

        file_size = feats.get("file_size")
        if isinstance(file_size, (int, float)) and not isinstance(file_size, bool):
            props.append({"name": "lotb:fileSize", "value": str(int(file_size))})
        sha256 = feats.get("sha256_hash")
        if isinstance(sha256, str) and sha256:
            props.append({"name": "lotb:sha256", "value": sha256})

        props.append({"name": "lotb:verdict", "value": _verdict(result)})
        props.append({"name": "lotb:confidence", "value": "{0:.4f}".format(float(result.confidence))})
        props.append({"name": "lotb:format", "value": _format_label(result, name)})
        props.append({"name": "lotb:severity", "value": _severity(result)})

        component: Dict[str, Any] = {
            "type": "file",
            "name": name,
            "properties": props,
        }
        if name.lower().endswith(MODEL_EXTENSIONS):
            component["purl"] = "pkg:generic/{0}".format(name)
            props.append({"name": "lotb:modelPurl", "value": "pkg:generic/{0}".format(name)})

        components.append(component)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "LordofTheBrines",
            }
        },
        "components": components,
    }
