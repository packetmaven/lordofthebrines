"""
Core detector module for LordofTheBrines.
"""
import logging
import os
from typing import Dict, Any

from config import Config
from result import DetectionResult
import extractor
import ensemble
from yara_detector import scan_bytes as yara_scan
from fickling_hook import validate_bytes as fickling_validate

logger = logging.getLogger("lordofthebrines.detector")


class LordofTheBrines:
    """
    Main class for the LordofTheBrines detection system.
    """

    def __init__(self, config: Config):
        self.config = config
        logger.info("Initializing LordofTheBrines detector")
        self.feature_extractor = extractor.FeatureExtractor(config)
        self.model_ensemble = ensemble.ModelEnsemble(config)
        logger.info("LordofTheBrines detector initialized successfully")

    def scan_file(self, file_path: str) -> DetectionResult:
        logger.info(f"Scanning file: {file_path}")
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        with open(file_path, "rb") as f:
            pickle_data = f.read()
        
        return self.scan_data(pickle_data, file_path)

    def scan_data(self, data: bytes, file_name: str = "<in_memory_pickle>") -> DetectionResult:
        logger.info(f"Scanning pickle data ({len(data)} bytes)")
        try:
            # 0. Route non-pickle containers, artifacts and source stages.
            # NumPy containers (.npy/.npz and .npy members inside zip/tar)
            # may hide XOR-wrapped native executables.
            try:
                import npy_triage
                if getattr(self.config, "enable_npy_triage", True):
                    verdict = npy_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as npy_e:
                logger.debug(f"NumPy triage skipped: {npy_e}")
            # Weight-space triage: undisclosed weight modifications and
            # payload-shaped tokenizer vocabulary (CrowdStrike LoRA
            # stage 1, Neural Sentinel). Review tier only; speaks only
            # when it has findings, and defers to the format triages
            # for malformed/rigged containers and final benign verdicts.
            try:
                import weights_triage
                if getattr(self.config, "enable_weights_triage", True):
                    verdict = weights_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as wt_e:
                logger.debug(f"Weights triage skipped: {wt_e}")
            # GGUF models can hide payloads past the last tensor and
            # poisoned chat templates in metadata.
            try:
                import gguf_triage
                if getattr(self.config, "enable_gguf_triage", True):
                    verdict = gguf_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as gguf_e:
                logger.debug(f"GGUF triage skipped: {gguf_e}")
            # Safetensors strictness: declared extents must fill the file.
            try:
                import safetensors_triage
                if getattr(self.config, "enable_safetensors_triage", True):
                    verdict = safetensors_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as st_e:
                logger.debug(f"Safetensors triage skipped: {st_e}")
            # Chat-template files (tokenizer_config.json, chat_template.jinja).
            try:
                import template_triage
                if getattr(self.config, "enable_template_triage", True):
                    verdict = template_triage.route_file(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as tpl_e:
                logger.debug(f"Template triage skipped: {tpl_e}")
            # Agent configuration files (Claude/Gemini settings hooks,
            # Cursor rules); the AI Hulud loader-trigger surface.
            try:
                import agent_config_triage
                if getattr(self.config, "enable_agent_config_triage", True):
                    verdict = agent_config_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as ac_e:
                logger.debug(f"Agent config triage skipped: {ac_e}")
            # TFLite code-execution custom operators and tiny ONNX dummies.
            try:
                import tflite_triage
                if getattr(self.config, "enable_tflite_triage", True):
                    verdict = tflite_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as tf_e:
                logger.debug(f"TFLite triage skipped: {tf_e}")
            # ClickFix lure documents (markdown / HTML download pages).
            try:
                import lure_triage
                if getattr(self.config, "enable_lure_triage", True):
                    verdict = lure_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as lure_e:
                logger.debug(f"Lure triage skipped: {lure_e}")
            # PyInstaller CArchives: walk the member TOC and analyze the
            # extracted content (runs before artifact triage so a
            # PyInstaller executable gets the more specific verdict).
            try:
                import pyinstaller_triage
                if getattr(self.config, "enable_pyinstaller_triage", True):
                    verdict = pyinstaller_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as pyi_e:
                logger.debug(f"PyInstaller triage skipped: {pyi_e}")
            # VSIX extension zips and npm tarballs.
            try:
                import js_package_triage
                if getattr(self.config, "enable_js_package_triage", True):
                    verdict = js_package_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as pkg_e:
                logger.debug(f"JS package triage skipped: {pkg_e}")
            # Model artifacts: bare executables under model-ish names and
            # payloads embedded in media files.
            try:
                import artifact_triage
                if getattr(self.config, "enable_artifact_triage", True):
                    verdict = artifact_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as art_e:
                logger.debug(f"Artifact triage skipped: {art_e}")
            # JavaScript source members (standalone .js files; package
            # members are handled by js_package_triage above).
            try:
                import js_source_analyzer
                if getattr(self.config, "enable_js_source_analysis", True):
                    routed = js_source_analyzer.maybe_analyze(data, file_name, self.config)
                    if routed is not None:
                        return routed
            except Exception as js_e:
                logger.debug(f"JavaScript source analysis skipped: {js_e}")
            # Python source files carry loader stages (exec-into-namespace,
            # decrypt-and-ctypes-load, platform-targeting controllers) that
            # never touch pickle opcodes.
            try:
                import py_source_analyzer
                if getattr(self.config, "enable_py_source_analysis", True):
                    routed = py_source_analyzer.maybe_analyze(data, file_name, self.config)
                    if routed is not None:
                        return routed
            except Exception as py_e:
                logger.debug(f"Python source analysis skipped: {py_e}")

            # 1. Feature Extraction
            features = self.feature_extractor.extract_features(data)
            logger.debug(f"Extracted features: {features}")

            # 1b. Optional YARA/Fickling enrichment
            try:
                if getattr(self.config, 'enable_yara', False):
                    rules_path = getattr(self.config, 'yara_rules_path', None)
                    yres = yara_scan(data, rules_path)
                    features.update(yres)
                if getattr(self.config, 'enable_fickling_hook', False):
                    fres = fickling_validate(data)
                    features.update(fres)
            except Exception as enr_e:
                logger.debug(f"Enrichment failed: {enr_e}")

            # 2. Model Prediction
            is_malicious, confidence, feature_importances = self.model_ensemble.predict(features)

            # 2b. EOP fail-closed (PickleCloak / Sysdig): a pickle that
            # cannot be fully parsed may hide opcodes that pickle.load
            # executes before the first fault. Never issue a confident
            # benign verdict on such a file.
            explanation = None
            if features.get("pickle_parse_error"):
                prefix_danger = int(features.get("pickle_prefix_dangerous_globals") or 0)
                # Tier-1 pairs parsed before the fault (protocol-4
                # STACK_GLOBAL streams carry no raw GLOBAL text form for
                # the prefix counter to find, but the GLOBAL-pair
                # classifier flags them the same way).
                tier1_prefix = bool(
                    features.get("has_suspicious_modules")
                    or features.get("has_suspicious_functions")
                )
                if prefix_danger > 0 or tier1_prefix:
                    is_malicious = True
                    confidence = max(confidence, 0.95)
                    refs = features.get("pickle_global_pairs") or []
                    if refs:
                        ref_txt = ", ".join(refs[:5])
                    else:
                        ref_txt = f"{prefix_danger} raw reference(s)"
                    explanation = (
                        f"Corrupted pickle: dangerous global(s) parsed before the mid-stream "
                        f"fault ({ref_txt}). pickle.load executes opcodes until the first "
                        "error, so these would run, likely Exception-Oriented-Programming "
                        "payload concealment."
                    )
                elif not is_malicious:
                    confidence = min(confidence, 0.50)
                    explanation = (
                        "Corrupted/unparseable pickle: full static analysis is impossible and "
                        "pickle.load would execute any opcodes preceding the fault point. "
                        "Treat as untrusted and review manually (possible EOP concealment)."
                    )
            # Unknown-module GLOBAL invocation chains: every known-safe
            # model module is allowlisted, so a callable chain resolving
            # into a module outside both the dangerous and safe sets
            # cannot be vouched for (the GHSA-g38g-8gr9-h9xp
            # recommendation: treat all unknown globals as dangerous by
            # default; weights-only refuses them outright). Fail closed
            # to review rather than confident benign.
            if (
                features.get("pickle_global_unsafe_modules")
                and not is_malicious
                and (
                    features.get("opcode_REDUCE", 0)
                    + features.get("opcode_NEWOBJ", 0)
                    + features.get("opcode_INST", 0)
                )
                > 0
            ):
                confidence = min(confidence, 0.50)
                unsafe_note = (
                    "GLOBAL invocation chain references module(s) outside the "
                    "model-safe allowlist; treat as untrusted and review manually."
                )
                explanation = (
                    (explanation + " " + unsafe_note) if explanation else unsafe_note
                )
            # Archive-shaped files that no tolerant reader could open
            # (corrupted central directory, impossible offsets, corrupt
            # extra fields): the Exception-Directed-Programming scanner-
            # evasion class (Hide-and-Seek, USENIX Sec '26). The members
            # could not be inspected, so fail closed to review.
            if features.get("zip_unscannable") and not is_malicious:
                confidence = min(confidence, 0.50)
                unscan_note = (
                    "Archive-shaped file could not be fully opened (corrupted directory "
                    "or member metadata); contents were not inspected. Treat as untrusted "
                    "and review manually."
                )
                explanation = (
                    (explanation + " " + unscan_note) if explanation else unscan_note
                )
            # Password-protected archive members are unscannable; a
            # documented malware-delivery evasion (the JFrog Spaces
            # campaign shipped infostealers in password-protected ZIPs).
            if features.get("zip_encrypted_members") and not is_malicious:
                confidence = min(confidence, 0.50)
                zip_note = (
                    "Archive contains password-protected members that cannot be scanned "
                    "(a known delivery evasion). Treat as untrusted and review manually."
                )
                # Append rather than overwrite: a corrupted pickle inside an
                # encrypted-member archive keeps both notes.
                explanation = (
                    (explanation + " " + zip_note) if explanation else zip_note
                )

            # 3. Result Formulation
            threat_type = "Malicious" if is_malicious else "Benign"
            if explanation is None:
                if is_malicious:
                    reasons = self.model_ensemble.get_top_explanations(features)
                    explanation = "; ".join(reasons) if reasons else "Malicious pickle detected."
                else:
                    explanation = "Benign pickle detected."

            result = DetectionResult(
                file=file_name,
                is_malicious=is_malicious,
                confidence=confidence,
                threat_type=threat_type,
                explanation=explanation,
                feature_importances=feature_importances,
                features=features # Pass the extracted features to the result
            )
            return result

        except Exception as e:
            logger.error(f"Error scanning pickle data: {e}")
            # EDP fail-closed (Hide-and-Seek, USENIX Sec '26): a crafted
            # input that trips an internal exception must never receive a
            # clean benign verdict; a scanner aborting early is exactly
            # the Exception-Directed-Programming bypass class. Fail
            # closed to review confidence, the same tier the
            # unparseable-pickle and encrypted-zip caps use.
            return DetectionResult(
                file=file_name,
                is_malicious=False,
                confidence=0.50,
                threat_type="Analysis Error",
                explanation=(
                    f"Internal analysis error ({type(e).__name__}); the file could "
                    "not be fully inspected. Treat as untrusted and review manually."
                ),
                feature_importances={},
                features={},
            )


