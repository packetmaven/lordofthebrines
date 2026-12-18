# Statistical Methods in ![LordofTheBrines](LordoftheBrines.png)

This document explains the statistical methods LordofTheBrines actually
uses, for security professionals. Every method described here
corresponds to code in this repository; numbers are either measured on
the 231-test suite or on the offline trainer's holdout split. Where a
capability is deliberately absent, this document says so explicitly
rather than describing an aspirational design.

## Overview

LordofTheBrines is a static, execution-free scanner. Its detection
claims are fixture-verified, not rate-estimated: the test suite
reconstructs every malicious fixture from published campaign
indicators and asserts each is flagged, and pairs every detection
surface with benign controls that must stay below threshold. The
suite runs on Python 3.8 through 3.14. The offline-trained logistic
member reaches 0.9975 holdout accuracy and 0.9997 AUC on a
deterministic 2003-sample generated corpus (train_model.py, seed
20261218). No single "detection rate" percentage is claimed, because
real-world prevalence is unknown; the honest statement is what the
fixtures demonstrate.

## 1. Feature Extraction

Pickle-path scans populate a feature dictionary of roughly 43 to 47
features depending on the stream's shape (a benign dict carries a
few more indicators than a bare gadget); routed formats such as GGUF
and safetensors carry smaller, format-specific dictionaries from
their triage modules. The pickle-path features are:

- **Opcode statistics**: per-opcode counts, suspicious-opcode ratio,
  total opcode count (prefix-tolerant disassembly)
- **Structural properties**: object count, nesting depth, container
  type, inner-pickle and nested-zip markers
- **Byte statistics**: Shannon entropy, printable/null/high-bit
  ratios, compression ratio, byte diversity
- **Module references**: GLOBAL-pair classification tiers (dangerous,
  model-safe, unknown), suspicious module/function flags
- **String indicators**: eval/import indirection, base64 and
  homoglyph/zero-width token hits, pip-install invocations

The machine-learning members consume a fixed 17-element numeric
vector: ten continuous features plus seven boolean indicators
(`ml_detector.FEATURE_KEYS` plus the indicator set appended by
`_extract_vector`). The order is canonical and shared with the
serialized logistic artifact, so the two can never drift.

## 2. Feature Selection

The runtime scan path uses no automated feature selection: the
17-element vector was chosen by audit and is fixed. The repository
also ships `selection.py`, an offline experiment module implementing
ANOVA, RFE, RFA and MWTS-CA selection over feature dictionaries. It
is a research utility only and is not wired into the scan pipeline;
no runtime verdict depends on it.

## 3. The Voting Ensemble

The ensemble has exactly five members, each a real, distinct thing:

| Member | Weight | What it is |
|---|---|---|
| rule_engine | 2.4 | The audited rule set (opcode chains, string indicators, container heuristics) |
| logistic | 0.8 | One serialized logistic classifier (models/logistic_v2.json), trained offline on scanner-labeled fixtures |
| yara | 0.6 | Any matched rule from the compiled YARA rule set or its emulation fallback |
| ml_detector | 0.5 | Anomaly detector over the 17-element feature vector |
| bayesian_detector | 0.4 | Naive-Bayes probability vote |

The verdict is a weighted vote with threshold 0.5. The rule engine's
weight equals the summed weight of the three legacy mock slots it
replaced, which makes the verdict arithmetic provably stable in both
directions: the rule engine alone holds 2.4 of 4.7 total weight
(0.511, so a rule-engine hit is always malicious), and all four
auxiliary members together hold 2.3 of 4.7 (0.489, so they can never
flag a file the rule engine cleared). The logistic member skips
cleanly (vote 0, weight 0) when its artifact is missing.

## 4. Confidence Calibration

- **Temperature scaling**: raw rule confidence is calibrated through
  a logit-scaled sigmoid with a rule-based dynamic temperature
  (default 1.15; 0.85 when three or more strong indicators are
  present, 1.0 for two, at least 1.25 for weak evidence).
- **Platt calibration**: the logistic member's scores are calibrated
  by a held-out calibration split during offline training; the fitted
  scale and offset fold into the single coefficient vector stored in
  the artifact.
- **Fail-closed review tier**: files that cannot be fully inspected
  (parse faults, unknown-module GLOBAL chains, unscannable or
  encrypted containers, EDP-shaped corruptions) are capped at the
  0.50 review floor rather than receiving a confident benign verdict.
  This is the scanner's answer to inputs it cannot classify.

## 5. Bayesian and Anomaly Members

- **NaiveBayesPickle** computes a naive-Bayes probability over the
  feature indicators and votes malicious at probability >= 0.6.
- **The anomaly member** scores the static feature vector with an
  IsolationForest and a one-class SVM when scikit-learn is installed,
  falling back to an entropy/ratio heuristic otherwise. It scores
  static features, not execution traces; nothing in this scanner is
  ever executed.

## 6. Weight-Space Statistics

The weight-space triage applies robust statistics to model tensors:

- **Per-tensor scale profile**: per-element rms scales compared
  file-internally with median/MAD robust statistics (1.4826
  sigma-equivalent), gated by an extreme-ratio threshold (20x the
  file median) and a small-outlier-group ceiling (at most 2
  tensors). Legitimate heterogeneity (LayerNorm gains, grouped
  architecture roles) stays clean; single surgically-modified tensors
  land in review.
- **Base-model diff**: changed tensors are classified by the
  effective rank of their difference matrix (singular values within
  1e-3 of the largest), with low-rank updates treated as the
  disclosed LoRA-merge shape and a 10-20% mixed-change band held for
  review. All findings are review-tier only; a z-score cannot prove
  intent.

## 7. Container and Payload Statistics

- **XOR sweeps**: `.npy`/`.npz` and GGUF trailing regions are swept
  with all 256 single-byte XOR keys plus 2/4-byte repeating keys,
  with ELF/Mach-O/PE candidates validated through their magic
  structures (PE through `e_lfanew` to the `PE\0\0` signature).
- **Entropy profiles**: per-offset entropy curves rendered in the
  HTML dashboard.
- **Hashing**: SHA-256 for IOC matching of decoded payloads. There is
  no locality-sensitive hashing and no approximate matching.

## 8. Threat Intelligence Correlation

The optional `--threat-intelligence` flag enables source-based
enrichment through `provider.py`; results carry a
`threat_intelligence` field. Correlation is a lookup and attach step;
there are no Bayesian belief updates from external feeds.

## 9. Known Boundaries

- Static analysis cannot prove intent: weight-space and vocabulary
  findings are review-tier by design.
- Behavioral analysis is not implemented: the `--behavioral` flag is
  accepted for forward compatibility but enables no additional
  analysis in this version. The scanner is static-only by design.
- The Bayes error floor for pickle-based attacks is real: some
  malicious pickles are statistically indistinguishable from benign
  ones. The scanner's answer is fail-closed semantics (review tier)
  rather than a claim of theoretical optimality.

## Conclusion

The statistical foundation of LordofTheBrines is deliberately
conservative: a dominant, auditable rule engine that fixes verdict
semantics; auxiliary members that reinforce but cannot flip verdicts;
robust, file-internal statistics for the weight-space surface; and
fail-closed handling of everything the scanner cannot fully inspect.
The measurable claims are exactly those in the test suite and the
trainer holdout, and nothing in this document goes beyond what the
code does.
