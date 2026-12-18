"""
TFLite / ONNX model triage for LordofTheBrines.

TensorFlow Lite models are FlatBuffers of operators; custom "Flex"
operators (Select-TF ops) can invoke arbitrary TensorFlow ops. The
promptfoo ModelAudit research flagged a proof-of-concept model on
Hugging Face (Rammadaeus/tflite-flex-bypass-poc) whose custom operators, FlexWriteFile (write arbitrary files), FlexReadFile (read arbitrary
files), FlexPrintV2 (output exfiltration) and EagerPyFunc (arbitrary
Python execution), bypassed every scanner in Hugging Face's pipeline.
None of those operator names is ever legitimate in a distributed model.

Also flags implausibly small ".onnx" models: the Knostic Bittensor
miner shipped a dummy 69-byte ONNX file (a real model is orders of
magnitude larger) alongside an embedded Linux library.

Static, execution-free analysis only.

References:
    https://www.promptfoo.dev/blog/open-sourcing-modelaudit/
    https://www.knostic.ai/blog/bittensor-miner-on-hugging-face-targets-its-validator
"""

import logging
import os
from typing import Optional

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.tflite_triage")

# TFLite FlatBuffer identifier ("TFL3", "TFL2"); appears near the start.
_TFLITE_IDENTIFIERS = (b"TFL3", b"TFL2")
_TFLITE_SUFFIXES = (".tflite", ".tflm")
_ONNX_SUFFIX = ".onnx"
_ONNX_MIN_PLAUSIBLE = 512  # a real ONNX graph is far larger than this

# Custom operators that execute code or touch the filesystem. Flex ops
# per se are legitimate (converted models legitimately carry Select-TF
# ops like FlexLeakyRelu); only these names are dangerous.
_DANGEROUS_TFLITE_OPS = (
    b"FlexWriteFile",
    b"FlexReadFile",
    b"FlexPrintV2",
    b"EagerPyFunc",
)


def _is_tflite(data: bytes, file_name: str) -> bool:
    # Extension-gated only: TFLite FlatBuffers have no offset-0 magic,
    # and content-gating on the "TFL3" identifier would claim arbitrary
    # files that merely contain those bytes.
    return os.path.basename(file_name).lower().endswith(_TFLITE_SUFFIXES) and len(data) > 8


def route_bytes(data: bytes, file_name: str, config: Optional[Config] = None) -> Optional[DetectionResult]:
    """
    TFLite/ONNX router: flags TFLite models carrying code-execution or
    filesystem custom operators, and implausibly tiny ONNX models.
    Returns an explicit benign verdict for clean TFLite files; None
    (fall through) for anything that is not one of these formats.
    """
    base = os.path.basename(file_name)
    lower = base.lower()

    if _is_tflite(data, file_name):
        hits = [op.decode() for op in _DANGEROUS_TFLITE_OPS if op in data]
        if hits:
            return DetectionResult(
                file=file_name,
                is_malicious=True,
                confidence=0.95,
                threat_type="TFLite model with code-execution custom operators",
                explanation=(
                    "TFLite model carries dangerous custom operators: "
                    + ", ".join(hits)
                    + " (arbitrary file I/O or Python execution via Select-TF ops)"
                ),
                feature_importances={},
                features={"tflite_container": True, "tflite_dangerous_ops": hits},
            )
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.90,
            threat_type="Benign",
            explanation="TFLite model; no code-execution custom operators found.",
            feature_importances={},
            features={"tflite_container": True, "tflite_dangerous_ops": []},
        )

    if lower.endswith(_ONNX_SUFFIX):
        if 0 < len(data) < _ONNX_MIN_PLAUSIBLE:
            return DetectionResult(
                file=file_name,
                is_malicious=True,
                confidence=0.90,
                threat_type="Implausibly small ONNX model",
                explanation=(
                    f"ONNX file is only {len(data)} bytes, far below any real model graph "
                    "(the Bittensor miner shipped a dummy 69-byte ONNX alongside its payload)"
                ),
                feature_importances={},
                features={"onnx_container": True, "onnx_size": len(data)},
            )
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.90,
            threat_type="Benign",
            explanation="ONNX model of plausible size; size-based dummy-model check passed.",
            feature_importances={},
            features={"onnx_container": True, "onnx_size": len(data)},
        )

    return None