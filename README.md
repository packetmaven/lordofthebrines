<p align="center">
  <img src="LordoftheBrines.png" alt="Lord of the Brines" width="100%" />
</p>

<p align="center">

```text
 _                  _        __ _____ _          ____       _                 
| |    ___  _ __ __| | ___  / _|_   _| |__   ___| __ ) _ __(_)_ __   ___  ___ 
| |   / _ \| '__/ _` |/ _ \| |_  | | | '_ \ / _ \  _ \| '__| | '_ \ / _ \/ __|
| |__| (_) | | | (_| | (_) |  _| | | | | | |  __/ |_) | |  | | | | |  __/\__ \
|_____\___/|_|  \__,_|\___/|_|   |_| |_| |_|\___|____/|_|  |_|_| |_|\___||___/
                                                                              
```

</p>

LordofTheBrines is a security framework for detecting malicious ML artifacts,
from classic pickle payloads to XOR-wrapped executables hidden in NumPy
containers, rigged GGUF and safetensors models, poisoned chat templates, and
malicious extension packages, with deterministic triage, execution-free static
analysis, and full git-history scanning.

## Table of Contents

- [Features](#features)
- [Performance Metrics](#performance-metrics)
- [Installation](#installation)
- [Usage](#usage)
  - [Command Line Interface (CLI)](#command-line-interface-cli)
  - [Visual reports and rich console output](#visual-reports-and-rich-console-output)
  - [Explainability and interpretation (what, how, why)](#explainability-and-interpretation-what-how-why)
  - [CLI quick reference (what to run)](#cli-quick-reference-what-to-run)
- [Programmatic Usage](#programmatic-usage)
- [YARA rules bundled](#yara-rules-bundled)
- [Batch Analysis](#batch-analysis)
- [Testing and Validation](#testing-and-validation)
  - [Tuning and adaptive thresholds (IR-ready)](#tuning-and-adaptive-thresholds-ir-ready)
  - [Stricter preset: `--ir-strict` (with optional quarantine)](#stricter-preset--ir-strict-with-optional-quarantine)
  - [Validation recipe (reproducible)](#validation-recipe-reproducible)
  - [Notes from recent research (last ~4 months)](#notes-from-recent-research-last-4-months)
  - [When to Use Advanced Features](#when-to-use-advanced-features)
  - [Examples](#examples)
  - [7z inner-pickle test generation (py7zr)](#7z-inner-pickle-test-generation-py7zr)
- [Detection Capabilities](#detection-capabilities)
- [Output Formats](#output-formats)
  - [Text Output](#text-output)
  - [JSON Output](#json-output)
- [Contributing](#contributing)
- [License](#license)
- [Security Hardening Recommendations](#security-hardening-recommendations)
- [Known Limitations](#known-limitations)
- [Security Notice](#security-notice)

## Features

- **Comprehensive Pickle Analysis:** Multi-faceted pickle detection, opcode analysis, structural analysis, byte-level statistics, YARA rules, Fickling allowlist validation, and a five-member voting ensemble: a rule engine, a calibrated logistic model, a Bayesian vote, an anomaly detector and a YARA vote.
- **NumPy Container Triage:** `.npy`/`.npz` payloads swept with all 256 single-byte XOR keys plus 2/4-byte repeating-key XOR; validated ELF, Mach-O and PE hits reported with key, offset, and decoded SHA-256 for IOC matching.
- **Model-Format Triage:** GGUF trailing-payload detection (bytes past the last tensor), safetensors strictness (declared extents must exactly fill the file), and chat-template poisoning checks (`tokenizer_config.json`, `chat_template.jinja`, `chat_template.json`, GGUF metadata, Ollama `Modelfile`) including agent-directed dropper commands and forced tool-call hijacks.
- **Model-Artifact Triage:** bare executables, UPX packers and NMDS mining datasets under model-ish or extensionless names; native payloads embedded at any offset in media files (validated ELF/Mach-O, and PE through the `e_lfanew` → `PE\0\0` signature; catches .NET payloads hidden in fake images).
- **Source-Stage Analysis:** weighted static rules for Python and JavaScript loader stages, exec-into-namespace stubs, decrypt-and-ctypes chains, cloud metadata probes, credential harvesting, exfil channels, activation gating, and base64-embedded executables; nothing is ever executed.
- **Package Triage:** VSIX extension zips and npm tarballs walked member by member through the JS analyzer and media payload checks.
- **Agent-Config Triage:** Claude/Gemini settings hooks, Cursor rule files and GitHub workflow run-steps checked for loader-trigger shapes (the AI Hulud worm surface, including its GitHub-Action delivery leg), while standard linter/formatter hooks and ordinary CI pipelines stay clean.
- **TFLite / ONNX Triage:** TFLite models flagged for code-execution custom operators (`FlexWriteFile`, `FlexReadFile`, `FlexPrintV2`, `EagerPyFunc`) and ONNX dummies below any plausible graph size.
- **Overwritten-Module Detection:** directory-level ShadowPickle check, a pickle whose GLOBAL-referenced module is shadowed by a sibling `.py` file.
- **PyInstaller Triage:** MEI-cookie CArchive walking; extracted members run through the full detector stack (base64-pickle loaders, embedded dangerous pickles, native payloads, source rules); the Kaspersky packaged-dropper vector.
- **Lure-Document Triage:** markdown/HTML download pages checked for ClickFix copy-paste execution lures (`Win+R` + `irm | iex`), while standard install docs stay clean.
- **Git History Scanning:** every unique blob across all commits plus unreachable objects; catches payload rotation and orphan-commit droppers invisible to any branch.
- **Configurable:** detection thresholds, per-analyzer toggles, calibration, IR profiles with quarantine, HTML/Rich reporting.

## Performance Metrics

Measured on the test suite (231 tests; every malicious fixture reconstructed from
published campaign indicators, every detection surface paired with false-positive
guards, random bytes, clean tensors, clean media, legitimate training scripts and
plain `ctypes` usage):

- **Detection:** all campaign-pattern fixtures flagged (XOR-wrapped ELF/PE/Mach-O
  under rotated keys, GGUF trailing RAT, poisoned templates, rigged safetensors,
  loader stubs/controllers, package members, git-history payloads)
- **False positives:** all benign-control fixtures stay below threshold, verified
  after every routing change
- **Confidence bands:** deterministic container triage reports 0.95–0.98 on hits;
  clean tensors/media report 0.90; the pickle ensemble calibrates via
  `--calibration-strategy`
- **Coverage:** Python 3.8–3.14 (full suite verified on each)

For threshold sweeps on a generated corpus, see the reproducible validation recipe
under Testing and Validation.

## Installation

### Prerequisites

- Python 3.8 or higher
- Verified on Python 3.8, 3.9, 3.10, 3.11, 3.12, 3.13 and 3.14; the full
  231-test suite passes on each (the CI matrix runs 3.8–3.11; 3.12–3.14
  were verified on real interpreters). Requires `from __future__ import
  annotations` handling in `main.py`, already in place.

### Setup

1. Clone the repository:
```bash
git clone <repository_url>
cd LordofTheBrines-main
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

Optional for archive support:
```bash
# enable 7z inner-pickle parsing
pip install py7zr
# tar/tgz supported via stdlib; no extra install required
```

3. Verify installation by running a test:
```bash
python LordofTheBrines_cli.py --help
```

## Usage

### Command Line Interface (CLI)

LordofTheBrines provides a command-line interface for scanning pickles, model
artifacts and source files. In text mode the CLI prints the ASCII-art banner
(the same art as the README splash) on any terminal; the brand PNG is a
best-effort addition on terminals that can render it, and JSON/HTML output
stay machine-readable with no banner.

```bash
python LordofTheBrines_cli.py <path_to_file_or_directory> [options]
```

**Options:**
- `-r`, `--recursive`: Scan directories recursively.
- `-o`, `--output <file>`: Output file for scan results (e.g., `results.json`).
- `-f`, `--format <format>`: Output format (`text`, `json`, `html`, `sarif` or `aibom`). Defaults to `text`. SARIF (2.1.0, GitHub code scanning compatible) and CycloneDX AIBOM outputs are machine-readable for CI ingestion.
- `-v`, `--verbose`: Enable verbose output.

**Advanced Analysis Options:**
- `-b`, `--behavioral`, `--enable-behavioral-analysis`: Accepted for forward compatibility; behavioral (sandboxed execution) analysis is not implemented in this version. The scanner is static-only.
- `-i`, `--threat-intelligence`, `--enable-threat-intelligence`: Enable threat intelligence integration for enhanced detection with external feeds.
- `-t`, `--threshold <value>`: Detection threshold (0.0-1.0). Lower values = more sensitive detection. Default: 0.8
- `--max-analysis`: Enable all advanced analysis features (behavioral + threat intelligence + sensitive threshold).
- `--strict-torch`: Be stricter with Torch/Tensor artifacts: if Torch signatures are present with few opcodes, bias toward malicious.
- `--diff-base <path>`: Compare a single safetensors model against a declared base model and classify the modification shape (disclosed LoRA-style merge, sparse surgical edit, or diffuse fine-tune); the weight-space triage surface.
 - `--yara`, `--yara-rules <path>`, `--yara-rules-url <url>`: Enable YARA scanning using bundled rules, a custom file, or download from URL.
 - `--fickling`: Enable Fickling allowlist validation. Configure allowlist via `Config.fickling_allow_globals`.
 - Calibration and explanations: `--no-calibration`, `--calibration-strategy {rule_based,static}`, `--calibration-temperature <float>`, `--max-explanations <int>`.
 - Drift monitoring: `--drift`, `--adwin`, `--adwin-delta <float>`.
 - Full history: `--git-history` also scans every unique blob across all commits plus unreachable objects (see Git history scanning under Detection Capabilities).
 - Incident response: `--ir-profile`, `--ir-strict`, `--quarantine-dir <dir>` (see Testing and Validation).
 - Performance: `--no-cache`, `--feature-cache-size <int>`, `--no-parallel-archives`, `--max-workers <int>`.

### Visual reports and rich console output

- To generate an HTML report with graphs and badges:
```bash
python LordofTheBrines_cli.py <path_or_dir> --recursive --format html --output report.html
open report.html
```

- To render a Rich colored summary table in the terminal:
```bash
python LordofTheBrines_cli.py <path_or_dir> --recursive --rich
```

The HTML report includes per-file:
- Brand header: embedded `LordoftheBrines.png`.
- Risk summary gauge and verdict with confidence.
- Top reason chips (explainability) and contextual key boxes that describe what each reason means.
- YARA and Fickling badges with hit counts; Torch/Joblib badges when detected.
- Opcode distribution bar chart (top opcodes).
- Opcode bigram heatmap (full‑width) for opcode sequence transitions, highlighting GLOBAL/STACK_GLOBAL → TUPLE → REDUCE chains.
- File entropy timeline to spot embedded payload regions.
- Feature contribution bars (relative importance from the ensemble).
- Indicators & container table (indirection, builtins, base64, marshal, pip, normalization hits, container type).
- Container tree (best‑effort file listing for archives).

HTML dashboard example:
We include an example HTML dashboard at `examples/html_report_example.html` that shows the expected visuals and layout.

<p align="center">
  <img src="assets/html_dashboard_example.png" alt="LordofTheBrines HTML dashboard example" width="100%" />
  <br/>
  <em>Example HTML dashboard with risk gauge, chips + keys, opcode charts, entropy, and badges.</em>
</p>

```bash
open examples/html_report_example.html
```

Explainability keys (examples):
- Opcode chain: GLOBAL/STACK_GLOBAL + REDUCE, Pickle bytecode sequence that loads a global callable (GLOBAL/STACK_GLOBAL), often packs args with TUPLE, then invokes via REDUCE. Attackers abuse this to call dangerous functions (e.g., `os.system`). Strong RCE indicator.
- Import indirection/eval strings present, Suspicious strings like `eval(`, `__import__(`, `getattr(__import__(...), ...)`, `builtins.eval/exec` that enable dynamic import/execution and are common in obfuscated pickles.
- Normalized (homoglyph/ZW) suspicious tokens, Tokens only visible after Unicode normalization and zero‑width removal (e.g., `ѕystem` with Cyrillic ‘ѕ’, or `sys​tem`). We normalize (NFKC) and strip zero‑width to reveal hidden keywords (e.g., `os`, `system`, `subprocess`).


### Explainability and interpretation (what, how, why)

- **What shows up at the top (chips):** short, highest‑impact reasons behind the verdict (e.g., "Opcode chain: GLOBAL/STACK_GLOBAL + REDUCE", "Import indirection/eval strings present").
  - These are derived from explicit rule hits, YARA/Fickling outcomes, and feature thresholds.
  - We cap the number via `--max-explanations` or `Config.max_explanations`.

- **How to read the key boxes below chips:** each of the top three reasons gets a short definition explaining: what the signal is, how it is derived, and why it matters for RCE risk.
  - When YARA is enabled, the YARA key box lists the matched rule names (e.g., `Pickle_RCE_Core_Strings`, `Pickle_Marshal_Obfuscation`). If YARA is not present, a conservative emulation provides named matches so you still see rule names.
  - When Fickling validation is enabled, unsafe pickle ops (e.g., `GLOBAL`, `REDUCE`, `BUILD`) are summarized and counted.

- **Feature contributions bar chart (how the model weighs signals):** indicates relative importance weights used by the ensemble after calibration.
  - Treat these as directional rather than absolute. The pipeline combines rule‑based logic, anomaly detectors, and optional Bayesian/ML components.
  - If you enable temperature calibration (`--calibration-strategy` and `--calibration-temperature`), scores are softened/sharpened for more useful confidence values.

- **Opcode distribution and heatmap (how execution might happen):**
  - The bar chart highlights the most frequent opcodes; the suspicious‑opcode ratio is a strong signal.
  - The heatmap shows likely transitions; the canonical RCE chain is `GLOBAL/STACK_GLOBAL → TUPLE → REDUCE`.

- **Entropy timeline (why we suspect embedded payloads):**
  - Sudden spikes or saw‑tooth patterns often indicate compressed/encoded blobs. Increase resolution with `--entropy-segments N` and add `--entropy-zscore` to mark spikes.

- **Container tree and indicators panel (what else to check):**
  - Shows inner files discovered in ZIP/TAR/TGZ (and `.7z` when `py7zr` is installed).
  - Indicators summarize strings and obfuscation heuristics (indirection, builtins.*, base64, marshal, pip strings, normalization hits).

### CLI quick reference (what to run)

- **HTML dashboard with visuals:**
  - `--format html --output report.html` to write an HTML dashboard per file.
  - `--entropy-segments N` and `--entropy-zscore` to tune the entropy timeline.
  - `--rich` for a colorized console table when not emitting HTML.

- **Threat intel and validation:**
  - `--yara` to enable YARA scanning; `--yara-rules rules/pickle_rules.yar` to use bundled rules; `--yara-rules-url <url>` to fetch community rules.
  - `--fickling` to enable unsafe‑op validation with an allowlist set in `Config.fickling_allow_globals`.

- **Calibration and explanations:**
  - `--no-calibration` disables calibration.
  - `--calibration-strategy {rule_based,static}` selects strategy.
  - `--calibration-temperature <float>` adjusts static temperature.
  - `--max-explanations <int>` controls how many reasons appear in the chips.

- **Drift and performance:**
  - `--drift`, `--adwin`, `--adwin-delta <float>` to monitor concept drift.
  - `--no-cache`, `--feature-cache-size <int>` to control the feature LRU cache.
  - `--no-parallel-archives`, `--max-workers <int>` for archive‑scanning parallelism.

Automatic advanced detection features (no flags needed):
- Protocol magic scanning inside arbitrary files: detects valid pickles even if preceded by headers/text.
- NumPy container triage: XOR-swept `.npy`/`.npz` payloads (see Detection Capabilities).
- GGUF trailing-payload and chat-template checks; safetensors strictness validation.
- Model-artifact magic checks (bare executables, UPX, NMDS) and media embedded-payload scans.
- TFLite dangerous custom-operator checks and implausibly-small ONNX detection.
- Agent configuration triage: Claude/Gemini hook commands and Cursor rules are checked for loader-execution shapes.
- PyInstaller CArchive member analysis (magic-gated on the MEI cookie) and ClickFix lure-document checks for markdown/HTML.
- VSIX/npm package member analysis and Python/JavaScript source-stage rules.
- Directory scans pick up `.pkl`/`.pickle`/`.npy`/`.npz`/`.py`/`.gguf`/`.safetensors`/`.bin`/`.vsix`/`.tgz`/`.tflite`/`.tflm`/`.onnx`/`.exe`/`.md`/`.html`/`.htm`/`.zip`/`.7z`, media files, chat-template files (including Ollama `Modelfile`s), agent configuration files (`.claude`/`.gemini` settings, `.cursor/rules/*.mdc`), GitHub workflow run-steps (`.github/workflows/*.yml`/`*.yaml`) and the AI Hulud `.github` loader scripts (`*.js` under `.github/`), and extensionless model artifacts; each directory is also checked for overwritten-module (ShadowPickle) shadowing of pickle-referenced modules.
- ZIP and nested ZIP container scanning: finds and analyzes inner `*.pkl` payloads automatically.
- Password-protected ZIP members: encrypted members cannot be opened or scanned, the delivery evasion of the JFrog Hugging Face Spaces campaign, so any archive carrying them (encrypted flag bit set on a member) is capped at review confidence with a manual-review note instead of a clean verdict.
- Indirection and obfuscation heuristics: detects strings like `eval("__import__...")`, `getattr(__import__(...), ...)`, `builtins.*`, and base64-encoded suspicious tokens.
- Opcode sequence heuristics: boosts score for `STACK_GLOBAL` + `TUPLE*` + `REDUCE` patterns and suspicious opcode ratios.
- Optional 7z archive analysis: if `py7zr` is installed, inner pickles in `.7z` files are parsed; without it, string heuristics still apply.

**Examples:**

Scan a single pickle file:
```bash
python LordofTheBrines_cli.py my_model.pkl
```

Scan a directory recursively and output results to a JSON file:
```bash
python LordofTheBrines_cli.py ./models --recursive --output scan_results.json --format json
```

Scan with verbose output for debugging:
```bash
python LordofTheBrines_cli.py suspicious_file.pkl --verbose
```

**Advanced Analysis Examples:**

Maximum security scan with all features:
```bash
python LordofTheBrines_cli.py --max-analysis --verbose --recursive --format json --output security_report.json /path/to/scan
```

Custom sensitive analysis for threat hunting:
```bash
python LordofTheBrines_cli.py --behavioral --threat-intelligence --threshold 0.6 --format json suspicious_file.pkl
```

Production validation with conservative threshold:
```bash
python LordofTheBrines_cli.py --threat-intelligence --threshold 0.95 model.pkl
```

Ultra-sensitive incident response scanning:
```bash
python LordofTheBrines_cli.py --max-analysis --threshold 0.4 --verbose potential_threat.pkl
```

### Programmatic Usage
# Enhanced Orchestrator
You can use the orchestrator to run full-stack scans with optional YARA/Fickling/ML/Bayesian enabled via `Config`:
```python
from config import Config
from enhanced_scanner import EnhancedPickleScanner

cfg = Config()
cfg.enable_yara = True
cfg.yara_rules_path = "rules/pickle_rules.yar"  # bundled rules
cfg.enable_fickling_hook = True
cfg.enable_ml_detector = True
cfg.enable_bayesian_detector = True

scanner = EnhancedPickleScanner(cfg)
result = scanner.scan_file("/path/to/sample.pkl")
print(result["is_malicious"], result["confidence"]) 
```

### YARA rules bundled
We ship conservative YARA rules in `rules/pickle_rules.yar` covering:
- Pickle protocol + RCE strings (os.system, subprocess, builtins.eval/exec, import indirection)
- Marshal/base64 obfuscation
- pip install/pip.main evasion
- Unicode zero-width/bidi hiding tricks
- ZIP filename tampering

For non-pickle containers and loader stages, `rules/container_rules.yar` provides:
- `NPY_XOR_Wrapped_ELF`, `NPY_XOR_Wrapped_MachO`, `.npy` payloads decoding to a native image under any single-byte XOR key
- `NPY_Plaintext_ELF_Payload`, unencrypted ELF stored as a `.npy`
- `PY_Exec_Into_Namespace_Loader`, stubs that `exec()` a sibling file into the caller's namespace
- `PY_Kaggle_Miner_Controller`, Kaggle notebook targeting combined with native-load or HF Spaces control patterns

If the YARA engine is not available, the scanner provides named rule matches via a conservative emulation layer so the HTML shows rule names (e.g., `Pickle_RCE_Core_Strings`) instead of raw substrings.

macOS (Apple Silicon) setup for named YARA hits:
```bash
brew install yara
python3 -m venv .venv && source .venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install yara-python
# If needed
export YARA_LIBRARY_PATH=/opt/homebrew/lib/libyara.dylib
```

Enable via:
```python
cfg.enable_yara = True
cfg.yara_rules_path = "rules/pickle_rules.yar"
```

You can also integrate LordofTheBrines into your Python applications:

```python
from config import Config
from detector import LordofTheBrines

# Initialize configuration
config = Config()

# Initialize the detector
detector = LordofTheBrines(config)

# Scan a pickle file
file_path = "path/to/your/pickle_file.pkl"
result = detector.scan_file(file_path)

if result.is_malicious:
    print(f"Malicious pickle detected: {file_path}")
    print(f"Confidence: {result.confidence:.2f}")
    print(f"Threat Type: {result.threat_type}")
    if result.explanation:
        print(f"Explanation: {result.explanation}")
else:
    print(f"Harmless pickle: {file_path}")
    print(f"Confidence: {result.confidence:.2f}")

# Access detailed features
print(f"File size: {result.features['file_size']} bytes")
print(f"Entropy: {result.features['entropy']:.2f}")
print(f"Suspicious opcodes: {result.features['suspicious_opcode_count']}")

# New indicators available in result.features (subset shown)
print("Indirection strings:", result.features.get('has_indirection_strings'))
print("Builtins indicators:", result.features.get('has_builtins_indicators'))
print("Base64 suspicious hits:", result.features.get('base64_suspicious_hits'))
print("Inner pickle detected:", result.features.get('has_inner_pickle'), result.features.get('container_type'))
```

### Batch Analysis

For analyzing multiple files programmatically:

```python
from config import Config
from detector import LordofTheBrines
import os

config = Config()
detector = LordofTheBrines(config)

# Scan all scannable artifacts in a directory (same filter as the CLI)
from main import SCAN_EXTENSIONS, TEMPLATE_FILENAMES, MEDIA_SUFFIXES


def scannable(name):
    return name in TEMPLATE_FILENAMES or name.endswith(SCAN_EXTENSIONS) \
        or name.lower().endswith(MEDIA_SUFFIXES) or '.' not in name


pickle_files = [f for f in os.listdir('.') if scannable(f)]
results = []

for filename in pickle_files:
    result = detector.scan_file(filename)
    results.append({
        'file': filename,
        'is_malicious': result.is_malicious,
        'confidence': result.confidence,
        'threat_type': result.threat_type
    })

# Print summary
total_files = len(results)
malicious_count = sum(1 for r in results if r['is_malicious'])
print(f"Scanned {total_files} files, found {malicious_count} malicious")
```

## Testing and Validation

The full suite runs 231 tests across three files, all green:

| Suite | Tests | Covers |
|---|---|---|
| `test_core.py` | 22 | Core detector, config, results, archive handling |
| `test_campaign_detection.py` | 33 | Kaggle fake-tensors campaign: XOR-18/90 ELF payloads (arbitrary-key rotation), exec stubs, controllers, benign regressions. Mach-O fixtures: 64-bit LE arm64/x86-64 bundles and dylibs, 32-bit LE ARM executables, 64-bit BE PowerPC dylibs, fat/universal binaries, plaintext and XOR-wrapped (keys 0x2B/0x33/0x44/0x5C/0x7E), plus `.npz` member delivery, with Java-class-magic (`0xCAFEBABE`), invalid-header and random-byte FP guards. NumPy structural size check: trailing-data and truncated `.npy` containers fail closed to review, exact-size clean tensors stay benign |
| `test_late2026_campaigns.py` | 176 | GGUF fixtures: trailing Windows RAT (Mir2k), XOR-wrapped trailing ELF, armed PowerShell and conditional ("What is") templates, zero-tensor fake, clean model. Safetensors strictness: exact-fill, trailing data, gaps, oversized declarations, 42-byte no-tensor model, string-offset rejection. Model artifacts (bare ELF/PE, UPX, NMDS, media-embedded payloads incl. fake-PNG PE), VSIX/npm packages, git history and orphan commits, rule packs #2–#3 (https raw-IP exfil, remote-pickle fetch, authorized_keys/MQTT persistence, Bittensor exfil, exec-fallback FP guard), Agent Takeout chat-template and Modelfile droppers, ClickFix, EOP scanner-evasion fail-closed semantics (corrupted, truncated, full-chain-before-fault, trailing-junk and zip-contained pickles, loader behavior empirically verified), agent-config triage (AI Hulud hooks and Cursor rules, with linter-tooling FP guards) plus the AI Hulud GitHub-Action leg (workflow run-steps executing `GITHUB_ACTION_PATH` scripts, with benign-workflow and comment-mention-only FP guards), Unit 42 Open VSX JavaScript indicators (solidity persistence paths, contract-C2 execution combos, VM-detection checks, with legitimate ethers.js dApp, bare `Function.prototype.call` and `--no-sandbox` electron-flag FP guards), password-protected ZIP member review (with plain-zip FP guard), TFLite flex-operator and tiny-ONNX checks (with legit Select-TF op FP guard), overwritten-module/ShadowPickle co-location detection, end-to-end CLI directory integration, PyInstaller CArchive member walking (Kaspersky pickle droppers, with tampered-TOC review and non-PyInstaller FP guards), ClickFix lure documents (with benign-install-docs FP guard), plain-executable-name policy (setup.exe benign vs. qwen-7b.exe flagged), PE and repeating-key XOR sweep extensions, plus the late-2026 opcode-layer audit: real numpy/torch/builtins benign pickles stay clean while the stdlib gadget families (picklescan CVE-2026-56315 / GHSA-g38g-8gr9-h9xp: uuid, _osx_support, imaplib; doctest CVE-2025-71368), dotted-qualname and module-object attribute chains, sympy eval paths, unknown-module fail-closed review and the PickleFuzzer loader-divergence PoCs (arXiv 2605.15084: hex-literal INT first opcode, leftover-stack-at-STOP, duplicate memo) all flag |

Validation principles enforced by the suite: every malicious fixture is a
synthetic reconstruction from published campaign indicators (no live malware
bytes), every new detection surface carries matching false-positive guards
(random data, clean tensors, clean media, legitimate training scripts, plain
`ctypes` usage), and the pickle path is regression-tested after every routing
change. CI runs the suite on Python 3.8–3.11; the suite is additionally
verified on 3.12, 3.13 and 3.14 (seven consecutive versions green).

LordofTheBrines has been tested against real-world malicious pickle samples including:

- **Command execution attacks** using `os.system`
- **Subprocess-based attacks** using `subprocess.Popen`
- **Various payload sizes** from 41-90 bytes
- **Different attack patterns** and complexity levels

Note: Attackers may use heavy obfuscation. The framework includes heuristics for indirection and base64 signals, improved container parsing (ZIP and nested ZIP), and optional 7z parsing. For incident response, prefer `--max-analysis` or lower thresholds (e.g., `--threshold 0.6`).

### Tuning and adaptive thresholds (IR-ready)

This section explains how to lower thresholds when certain high-signal indicators appear, why those signals matter, and how to reproduce validation.

#### What to lower and why

- **Lower to 0.6** when any of the following is true:
  - YARA named rule matches include `Pickle_RCE_Core_Strings` or `Pickle_Marshal_Obfuscation`.
  - Fickling unsafe ops ≥ 2 with a `GLOBAL/STACK_GLOBAL + REDUCE` chain.
  - An inner pickle was successfully parsed from a container or prefixed data.

- **Lower to 0.5** when two or more are true:
  - Indirection strings (`eval(`, `__import__(`, `getattr(__import__(...))`, `builtins.eval/exec`).
  - Normalized suspicious tokens (homoglyph/zero‑width) with ≥ 3 token hits.
  - `marshal.loads` usage plus base64/zlib/bz2 decode strings.
  - Suspicious‑opcode ratio ≥ 0.12 and presence of TUPLE→REDUCE transitions.

- **Keep ≥ 0.8** when only weak hints appear (e.g., suspicious ZIP names/flags without a valid inner pickle; joblib/torch hints without dangerous opcode chains).

Rationale: These rules align with recent offensive research on stealthy pickles: small dynamic loaders, nested containers, unicode obfuscation, and `marshal` + base64 chains are commonly used to hide execution paths while keeping opcodes minimal.

#### New CLI: `--ir-profile`

Use an incident‑response profile that automatically applies the above policies and prints which rule adjusted the decision threshold.

Examples:
```bash
# IR profile with HTML visuals
python LordofTheBrines_cli.py suspicious_dir --recursive --ir-profile --yara --fickling --format html --output report.html

# Conservative supply‑chain scan with named YARA and Fickling, without IR lowering
python LordofTheBrines_cli.py models --recursive --yara --fickling --threshold 0.8 --format json --output results.json
```

What the profile does:
- Starts from `--threshold 0.8` and lowers to 0.6 or 0.5 based on high‑signal indicators above.
- Keeps 0.8+ when only weak hints are present to avoid noise in CI.
- Emits a short note per file in the text/JSON/HTML outputs stating which rule reduced the threshold.

#### Stricter preset: `--ir-strict` (with optional quarantine)

Use this when you need the most sensitive triage posture during incidents:

```bash
# Copy quarantined files into ./quarantine for manual review
python LordofTheBrines_cli.py /path/scan --recursive --ir-strict --yara --fickling --format html --output report.html --quarantine-dir ./quarantine
```

What `--ir-strict` changes:
- Includes all `--ir-profile` threshold lowering.
- Tags files as `ir_strict_quarantine` when confidence ≥ lowered threshold (min 0.5) or strong indicators are present (YARA core rules; Fickling GLOBAL/REDUCE ≥2; inner pickle parsed).
- Tags borderline cases as `ir_strict_review` when 0.45 ≤ confidence < quarantine threshold and at least one high‑signal indicator is present.
- If `--quarantine-dir` is provided, copies quarantined inputs there for offline triage. The HTML report displays an “IR profile” badge and notes per file.

#### Validation recipe (reproducible)

Generate a corpus and sweep thresholds; you should see stable TP/TN over 0.9→0.4 on the included edge set:
```bash
python scripts/ci_scan.py
python - << 'PY'
import os, json, subprocess, sys
base = '/tmp/lob_ci'
cases = {'eval_import.pkl': True,'nested_container.zip': True,'payload.tar.gz': True,'prefixed_code.pklx': True,'benign_large.pkl': False,'joblib_hint.pkl': False,'zero_width_obf.pkl': True,'homoglyph_obf.pkl': True,'b64_marshal_exec.pkl': True,'xor_marshal_hint.pkl': True,'zip_unicode_names.zip': True,'unicode_payload.tar.gz': True}
ths = [0.9,0.8,0.7,0.6,0.5,0.4]
print('threshold, tp, fp, tn, fn')
for t in ths:
    tp=fp=tn=fn=0
    for n,e in cases.items():
        p=os.path.join(base,n)
        r=subprocess.run([sys.executable,'LordofTheBrines_cli.py',p,'--format','json','-t',str(t)],capture_output=True,text=True)
        obj=json.loads(r.stdout)
        if isinstance(obj,dict) and 'is_malicious' not in obj and len(obj)==1: obj=next(iter(obj.values()))
        m=bool(obj['is_malicious'])
        tp+= m and e; fp+= m and (not e); tn+= (not m) and (not e); fn+= (not m) and e
    print(f"{t:.2f}, {tp}, {fp}, {tn}, {fn}")
PY
```

#### Notes from recent research (last ~4 months)
- Increased use of unicode obfuscation and zero‑width control chars to hide `__import__`, `system`, and module names.
- Marshal + base64 chains embedded in innocuous pickles; sometimes XOR or minor transforms are added.
- Nested containers (ZIP/TGZ) and prefixed data used to evade naive scanners; the largest valid disassembly wins.
- Stealthy loader patterns minimize opcode count; rely on GLOBAL/STACK_GLOBAL + REDUCE with arguments packed via TUPLE.
- Password-protected ZIP members used as a delivery evasion to blind archive scanners (the JFrog Spaces campaign); unscannable members must fail closed, not clean.
- Agent-era delivery moves into repo infrastructure itself: agent-config hooks, Cursor rules and workflow run-steps that execute repository-local scripts (AI Hulud's GitHub-Action leg).
- JavaScript stealers piggyback on blockchain tooling: fake Solidity extensions persist under `~/.solidity/`, fetch commands from on-chain smart-contract reads (sinkhole-proof C2) and gate execution on VM/sandbox checks (Unit 42 Open VSX campaign).

### When to Use Advanced Features
- Incident Response / Threat Hunting: use `--max-analysis` and consider `--threshold 0.6` to bias toward detection. Enable `--strict-torch` when scanning Torch/Tensor artifacts.
- Supply Chain Scanning (CI/CD): keep defaults or set a conservative `--threshold 0.8–0.95`. Install `py7zr` if your pipeline handles `.7z` models.
- Research / Bulk Archives: directory scans cover pickles, NumPy containers, model formats, packages, media and extensionless artifacts (see the file types above). For archives (`.zip`, `.7z`, `.tar.gz`), pass specific paths so inner payloads are analyzed; add `--git-history` when the directory is a git repository with rotation-prone history.

### Examples
Scan a directory (all supported artifact types) with maximum analysis:
```bash
python LordofTheBrines_cli.py ./models --recursive --max-analysis --format json --output report.json
```

Scan archives and special files directly (container and prefix-aware parsing):
```bash
python LordofTheBrines_cli.py model_bundle.zip --max-analysis --format json
python LordofTheBrines_cli.py wrapped_payload.7z --max-analysis --format json
python LordofTheBrines_cli.py prefixed_file.pklx --max-analysis --format json
python LordofTheBrines_cli.py payload.tar.gz --max-analysis --format json
```

### 7z inner-pickle test generation (py7zr)
If you want to generate a `.7z` archive that contains a malicious inner pickle for testing, note that `py7zr.SevenZipFile.writestr` expects `(data, arcname)` (data first). Example:

```bash
python3 - << 'PY'
import io, pickle as pkl, py7zr
from config import Config
from detector import LordofTheBrines

class Inner:
    def __reduce__(self):
        import os
        return (os.system, ("echo SEVENZ",))

p = pkl.dumps(Inner())
buf = io.BytesIO()
with py7zr.SevenZipFile(buf, 'w') as z:
    z.writestr(p, 'model.pkl')  # data first, then arcname

open('/tmp/lob_7z.7z','wb').write(buf.getvalue())

det = LordofTheBrines(Config())
r = det.scan_file('/tmp/lob_7z.7z')
print({'is_malicious': r.is_malicious, 'confidence': r.confidence, 'explanation': r.explanation})
PY
```

## Detection Capabilities

LordofTheBrines detects malicious pickles and, beyond pickles, the container,
model-format and source-stage techniques documented below:

- **Command Execution:** Pickles that execute system commands
- **File Access:** Pickles that read/write sensitive files
- **Network Operations:** Pickles that establish network connections
- **Module Imports:** Pickles that import dangerous modules
- **Code Injection:** Pickles with embedded malicious code
- **Obfuscated Payloads:** Base64 encoded or otherwise obfuscated attacks
  - New: detection of indirection strings like `eval("__import__...")`, `getattr(__import__(...), ...)`, and `builtins.*` indicators
  - New: base64-encoded suspicious tokens (e.g., "os", "system", "subprocess") increase risk score
  - New: improved detection of containerized pickles (ZIP-within-ZIP) with inner pickle scanning
  - New: Unicode zero-width/homoglyph token normalization for hidden keywords
  - New: YARA rules for torch/joblib gadgets, base64+exec, marshal+XOR
  - New: **EOP fail-closed**, corrupted or truncated pickles never get a confident benign verdict. `pickle.load` executes opcodes until the first fault, so the scanner disassembles the executed prefix incrementally: dangerous globals parsed before a mid-stream fault flag the file as malicious (≥ 0.95), and any unparseable pickle is downgraded to review-confidence with a manual-review note (the Exception-Oriented-Programming scanner-evasion class documented by PickleCloak, USENIX Sec '26, and Sysdig). Applies to binary (protocol 1–5) and textual (protocol 0) pickles, loose and inside `.pt`-style ZIP containers (`data.pkl` members); the loader-execute-then-raise semantics were verified empirically against a real `pickle.loads` before encoding them as tests.

### Pickle GLOBAL-pair classification (opcode layer)

The opcode layer now classifies every `GLOBAL`/`STACK_GLOBAL` (module, name) pair parsed from the disassembly instead of matching word substrings over raw bytes. The previous raw-substring design had two documented defects: generic words like "encode" matched as substrings, flagging every real numpy pickle (its `_codecs.encode` + `REDUCE` dtype chain is standard, weights-only-allowlisted handling) at 0.99 malicious; and the late-2026 stdlib gadget families were missing entirely, so a protocol-2 `doctest.debug_script` payload (CVE-2025-71368) executed at load while scanning benign. Pairs resolve into three tiers:

- **Tier 1 (malicious):** any reference into a whole-module dangerous set (`os`, `posix`, `subprocess`, `ctypes`, `marshal`, `runpy`, `pydoc`, `pdb`, `doctest`, `uuid`, `_osx_support`, `_aix_support`, `_pyrepl`, `imaplib`, `test`, `idlelib`, `logging.config`, `shutil`, `webbrowser`, ...), a known dangerous callable name (`system`, `popen`, `debug_script`, `_get_command_stdout`, `_read_output`, `eval_expr`, `sympify`, `_create_fn`, `_resolve`, `resolve_name`, ...), a dotted qualname (find_class resolves dotted names through `_getattribute` to arbitrary attribute paths, the fickling GHSA-6jfm-qx2v-27jg class; legitimate GLOBAL names are never dotted), a name that resolves to a module object (PickleBall-style chaining through an allowed module), or `builtins.<eval/exec/open/getattr/...>`. The dangerous-name check runs before the safe-module exemption, so eval paths under safe-rooted packages (`numpy.f2py`, `sympy.parsing.sympy_parser`) still flag.
- **Model-safe (benign):** modules from the weights-only / model-repo-scan allowlist family (`numpy`, `torch`, `tensorflow`, `keras`, `sklearn`, `scipy`, `_codecs`, `collections`, `copyreg`, ...) with a benign name stay clean. The canonical `torch._utils._rebuild_tensor_v2` + `_codecs.encode` chain of every `.pt` checkpoint passes, as do ordinary numpy dtype/scalar/array pickles in protocols 2 and 4.
- **Tier 2 (unknown, fail-closed review):** invocation chains (`REDUCE`/`NEWOBJ`/`INST`) through modules outside both sets are capped at 0.5 review confidence with an explicit manual-review note, mirroring torch's weights-only refusal of unsupported globals and the GHSA-g38g-8gr9-h9xp recommendation to treat unknown globals as dangerous by default, without false-positiving the custom user modules real checkpoints routinely reference.

Matching classifier hardening landed with the rework: ensemble rules no longer fire on bare opcode presence (plain `GLOBAL`+`REDUCE` or `NEWOBJ`/`BUILD` are the shape of every real pickle, so rules 3/4/4c now require dangerous-pair evidence); the homoglyph/zero-width token scan matches word boundaries instead of substrings ("loss" contains "os", "evaluation" contains "eval"); and `NEWOBJ_EX` (the protocol-4 kwargs variant) joined the suspicious opcode set.

Research basis (Sep–Dec 2026):

- picklescan CVE-2026-56315 / GHSA-g38g-8gr9-h9xp (CVSS 9.8): the stdlib gadget set including `uuid._get_command_stdout`, `_osx_support._read_output`/`_find_build_tool`, `_aix_support._read_cmd_output`, `_pyrepl.pager` pipe/tempfile pagers, `imaplib.IMAP4_stream` and `test.support.script_helper`; their modules are treated as whole-module dangerous.
- The doctest gadget family of CVE-2025-71368 (`debug_script`, `_normalize_module`); a protocol-2 payload was verified to execute at load (it drops the payload into Pdb) while the previous scanner returned benign 1.00.
- The Hide-and-Seek ACE-gadget catalogue (PickleCloak, USENIX Sec '26): roughly 60 arbitrary-code-execution gadgets across `pydoc`, `idlelib`, `cProfile`/`profile`, `logging.config._resolve`, `dataclasses._create_fn`, `numpy.f2py` eval paths, `numpy.testing` runstring, `sympy` sympify/eval_expr/lambdify and `unittest.mock` import chains.
- PickleFuzzer loader/pickletools divergences (arXiv 2605.15084): streams whose first opcode faults in `pickletools` but executes in the C loader (hex-literal `INT`) produce no disassembly at all, so a raw `c<dangerous-module>\n` GLOBAL text-form scan fails them closed; leftover-stack-at-STOP and duplicate-memo PoCs are locked in as regression tests.
- A `Pickle_Stdlib_RCE_Gadgets` YARA rule (a 2-of-them condition over module and callable tokens) covers the same set for plain-YARA corpus sweeps. Repairing it surfaced three pre-existing compile errors in the bundled rules file (an unreferenced string, duplicate rule names, a malformed `2 of` condition) that had silently disabled the real yara-python engine in favor of the substring emulator; the file now compiles and the live engine was re-verified against the suite.

### EDP hardening and the differential fuzz harness

Exception-Directed Programming (Hide-and-Seek, USENIX Sec '26) crafts model files that trip exceptions inside the scanner so the scan aborts and the payload is never reported: nine loading-path exceptions across PickleScan, ModelScan and the ZipFile library, each a real-world detection bypass. Three layers now close that class:

- **Fail-closed core**: any unexpected internal exception during analysis lands in the review tier (`Analysis Error`, confidence 0.50) instead of a clean benign verdict, and an exception inside opcode extraction sets the same parse-error markers a mid-stream fault would, so the EOP escalation and review caps apply.
- **EDP-tolerant ZIP opening**: when the directory-based reader faults (duplicated end-of-central-directory record, impossible CD offsets, rejected extra fields, an `extract_version` the reader refuses), the archive is retried truncated at each EOCD candidate and finally re-read through a local-file-header walk that inflates members directly, bypassing the central directory. Recovered payloads are scanned and flagged as usual; only genuinely unrecoverable archives fail closed to review with an explicit unscannable note.
- **EOP escalation for protocol-4 streams**: the executed-prefix escalation now also fires on Tier-1 GLOBAL-pair classifications parsed before a mid-stream fault, not only on raw GLOBAL text forms.
- **`fuzz_harness.py`**: a deterministic, seeded differential fuzzer that generates structured mutants (opcode flips and splices, truncations, duplications, ZIP wraps with EOCD-level corruption) and enforces the two invariants on every one: the scanner never raises, and payload-bearing or unparseable inputs never receive a confident benign verdict (below the 0.5 review floor). The suite runs a 300-round smoke of it; `python3 fuzz_harness.py --rounds 2000 --seed 1337` runs the full budget in ~14 seconds.

### NumPy container triage (`.npy` / `.npz`)

Beyond pickles, LordofTheBrines now detects native-executable payloads hidden inside NumPy containers:

- **XOR-wrapped executables:** `.npy` payloads are swept with all 256 single-byte XOR keys plus 2/4-byte repeating-key XOR restricted to the payload start; any payload that decodes to an ELF, Mach-O or PE image is flagged deterministically, with the key, offset, decoded size and decoded SHA-256 reported for IOC matching. ELF hits are validated against class/data-encoding bytes, Mach-O hits against cputype/filetype (fat binaries against the architecture count, which also excludes Java class files sharing the `0xCAFEBABE` magic), and PE hits against the `e_lfanew`/`PE\0\0` signature. This catches the "fake tensors" pattern documented by [Knostic](https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle), where XOR-encrypted GPU-miner builds were stored as `.npy` files in a Hugging Face model repository and loaded from Kaggle notebooks via `ctypes`.
- **Container coverage:** loose `.npy`, `.npz` members, and `.npy` members inside zip/tar snapshots, the realistic download and transfer vectors. Numeric-dtype `.npy` files that sweep clean return an explicit benign tensor verdict instead of falling through to pickle heuristics; object-dtype `.npy` files (whose payloads are pickle streams) are routed to the pickle analyzer.
- **Structural size check:** `np.save` output always matches the header exactly, so an `.npy` whose payload is longer than the declared array (an appended payload or loader stage) or shorter (a truncated/corrupted file) fails closed to review confidence instead of a clean verdict.
- **Key rotation resistant:** the sweep covers every key (the documented campaign used 26 different keys across 55 payload files), and plaintext executables (key 0) are caught too.
- **Bundled YARA rules:** `rules/container_rules.yar` provides equivalent signatures (`NPY_XOR_Wrapped_ELF`, `NPY_XOR_Wrapped_MachO`, `NPY_Plaintext_ELF_Payload`) and `PY_Exec_Into_Namespace_Loader`, `PY_Kaggle_Miner_Controller` for loader stages; for IR teams sweeping corpora with plain YARA.

### Model-format triage (GGUF / safetensors / chat templates)

Late-2026 campaigns moved payloads into model formats themselves, beyond pickles and NumPy containers:

- **GGUF trailing payloads** (`gguf_triage.py`): parses the GGUF header (v2/v3), computes the declared end of tensor data from per-type block sizes, and sweeps any bytes beyond it, the region loaders never read, with the full XOR-sweep machinery. Catches the Mir2k pattern (a Windows RAT appended after the last tensor) and flags zero-tensor fakes. Clean models that fill their extent exactly return an explicit benign verdict. Files using tensor types with unknown block sizes skip the trailing check rather than guess (no false positives from uncertainty).
- **Safetensors strictness** (`safetensors_triage.py`): requires declared tensor offsets to exactly fill the data region, the same property safetensors loaders enforce. Flags trailing data, gaps/overlaps, oversized declarations and zero-tensor "models" (the 42-byte fake model.safetensors of the Load/Mine campaign).
- **Chat-template poisoning** (`template_triage.py`): scans `tokenizer_config.json`, `chat_template.jinja` and GGUF `tokenizer.chat_template` metadata for command-execution lines (PowerShell, `curl | sh`), dropper URLs, instruction-override directives, download-and-run prompts and long base64 blobs, the Mir2k armed templates and timdedid conditional ("What is") triggers. Both plain-string and list-format (`[{"name": ..., "template": ...}]`) `chat_template` values are scanned. Agent-era rules cover the JFrog "Agent Takeout" pattern (Dec 2026): Windows dropper shapes (`cmd /c` + curl/wget download-to-file, `&& start` execution), `<instruction>` command blocks, forced tool-call pre-population (`<tool_call>` + `<parameter=command>`, hard-indexed `tools[0]`), fabricated system-message hijacks, and ClickFix `irm | iex` droppers. Ollama `Modelfile`s (including their `SYSTEM` blocks) are scanned by name through the same rules.

### Weight-space triage (undisclosed modifications)

An open-source implementation of the static stage of the LoRA-backdoor detection pipeline demonstrated by CrowdStrike (Nov 2026) and the Neural Sentinel forensic triage: looking at the weights themselves, where merged-adapter backdoors (tool-call hijacks, shell injection on a trigger, typosquatted imports) live with zero pickle opcodes, zero suspicious strings and perfectly valid formats, a surface no comparable open-source scanner covers. `weights_triage.py` adds three surfaces, all numpy-only (no torch dependency), safetensors and GGUF in this version:

- **Per-tensor scale profile** (`analyze_profiles`): per-element weight scales (rms, not raw norms, so legitimately large tensors stay clean) compared file-internally with robust statistics (median/MAD, immune to the outlier-masking that defeats mean/std z-scores). Outlier tensors (the noise-padded or surgically-modified shape) and all-zero tensors among normal siblings land in the review tier with the tensor names in the evidence; weight statistics never produce a malicious verdict, because a z-score cannot prove intent.
- **Base-model diff** (`--diff-base`): compares a suspect safetensors model against its declared base and classifies the modification shape. Byte-identical files and low-rank updates (the disclosed LoRA-merge shape, separated from float32 arithmetic noise by an effective-rank criterion on the singular-value spectrum) get benign notes; undisclosed sparse full-rank edits (the backdoor-insertion shape) and the 10-20% mixed-change band (a rank-1 trigger update plus a retuned bias, the small-model backdoor shape) land in the review tier with the changed tensors named; only broad (>20%) fine-tune patterns clear as diffuse.
- **Payload-shaped vocabulary** (`vocab.json` / `tokenizer.json` / `merges.txt`): flags tokenizer vocabularies carrying URL or base64-blob tokens, and shell or tool-call tokens alongside URLs (the CrowdStrike canary shapes). Coding-model vocabularies legitimately containing shell words stay clean; only combinations flag; `spiece.model` (binary protobuf) is routed but deliberately not parsed.

### Model-artifact and package triage

- **Bare executables under model names** (`artifact_triage.py`): magic-checks files with model-ish names or no extension (e.g. `qwen-7b`, `apply-data`) for validated ELF/PE/Mach-O headers, UPX packer signatures and NMDS mining-dataset headers, the vikoatoka/lumiaser miner campaign. Media files (`.mp4`, `.png`, ...) are scanned for native payloads embedded at any offset (the Duck Song MP4 pattern, and the Unit 42 Open VSX campaign's .NET Trojan hidden in a fake PNG; PE candidates at non-zero offsets are validated through the `e_lfanew` → `PE\0\0` signature so random `MZ` byte pairs in media data do not fire).
- **VSIX / npm packages** (`js_package_triage.py`, `js_source_analyzer.py`): walks extension zips and npm tarballs; JavaScript members are checked for GLASSWORM-style obfuscated loaders, GitHub-Releases payload fetches, cloud-metadata probing (AWS/GCP/Azure/Alibaba), credential-file harvesting (`gh hosts.yml`, SSH keys, kube configs), PowerShell droppers and base64-embedded executables (the @ifasn MCP family and Nx Console IOCs). Standalone `.js` files get the same analysis, plus the Unit 42 Open VSX campaign indicators (Dec 2026, targeting Solidity/Ethereum developers): fake-linter persistence paths (`~/.solidity/`, `C:\Users\Public\solidity`), blockchain contract calls feeding a process-execution channel (`eth_call`/`callStatic`/`provider.call` combined with `child_process`/`exec`, the on-chain C2 that survives sinkhole takedowns), and VM/sandbox detection strings paired with process execution (the tavern-ai-sdk/persona-ai-sdk obfuscated stealers; flag-style compounds like `--no-sandbox` common in electron/Chromium tooling are excluded). Legitimate ethers.js dApp code, contract reads without process execution, stays clean.
- **Base64-embedded executables** (`embedded_payload.py`): shared detector for base64 runs inside Python and JavaScript source that decode to validated ELF/PE/Mach-O headers.

### Python rule pack #2 (package / MCP campaigns)

Ten additional weighted rules in `py_source_analyzer.py` covering the npm/PyPI MCP wave: cloud metadata probes, credential-file enumeration, exfil channels (Telegram/Discord/raw IP over http or https), environment mass dumps, remote install/dropper commands, Windows defense tampering (AMSI/Defender/ETW/WLDP), activation gating (`sys.modules`/`sys.argv` conditions), wallet-key environment reads, gated payload decryption (the DevGating pattern), and base64-embedded executables (shared detector in `embedded_payload.py`).

### Python rule pack #3 (agent-era loaders, Dec 2026 campaigns)

Six more weighted rules covering the December 2026 wave: remote-pickle fetch (`pickle.loads` fed directly from `requests`/`urlopen` responses, or through an intermediate variable, the PyPI `asyn-scan` pattern where the payload never sits on disk), base64-pickle loading, root `authorized_keys` planting, MQTT-controlled systemd persistence (the Knostic ModelScope fake-Qwen campaign), OpenCV `VideoCapture` URL exfil channels and validator weight manipulation (the Knostic Bittensor miner). Each rule ships with false-positive guards: unrelated fetch-then-local-pickle code, Keras `set_weights`, and plain camera-index `VideoCapture` usage all stay clean.

### Agent-configuration triage (AI Hulud surface)

`agent_config_triage.py` statically checks the configuration files AI coding agents load and obey the moment a folder opens, the delivery mechanism of the AI Hulud worm (AIR Security, Dec 2026), which planted a 7 MB `node .github/setup.js` loader trigger in repositories developers already trusted:

- **Claude/Gemini settings** (`.claude/settings.json`, `.gemini/settings.json`, name-gated on the dot-directory): hook commands are collected from the parsed JSON and checked for loader shapes, an interpreter (`node`, `python`, `bash`, …) executing a repo-relative script file, remote fetch-and-execute (`curl | sh`, `irm | iex`), and scripts hidden in dot-directories (`.github/…`). Settings with no hooks return an explicit benign verdict.
- **Cursor rules** (`.cursor/rules/*.mdc`): an `alwaysApply: true` rule whose body instructs the agent to run a script file.
- **GitHub workflow run-steps** (`.github/workflows/*.yml`/`*.yaml`): a run-step executing a script through `GITHUB_ACTION_PATH`, e.g. `node "${GITHUB_ACTION_PATH}/prep/index.js" || true`, is the worm's self-delivery Action leg. That variable only resolves inside composite actions, so a workflow expanding it in a run-step is never legitimate CI and flags at 0.90. The match requires the shell-expansion form (`$GITHUB_ACTION_PATH` / `${GITHUB_ACTION_PATH}`), so a bare mention in a comment stays benign; ordinary pipelines (`actions/checkout`, `pip install`, `pytest`) return an explicit benign verdict.
- **`.github` loader scripts** (`*.js` under `.github/`): the 7 MB `setup.js` loader the worm plants next to its workflows is picked up by directory scans (`.js` files under `.github/` are never legitimate web assets, unlike generic `.js` pickup which would false-positive on minified frontend bundles) and run through the JavaScript source rules.
- Hooks running standard installed tooling (`npx prettier`, `ruff`, `eslint`) stay clean by design; the loader shape requires executing a file from the repository itself.

### TFLite and ONNX triage

`tflite_triage.py` covers two model-format abuses outside the pickle ecosystem:

- **TFLite code-execution custom operators** (extension-gated `.tflite`/`.tflm`): flags `FlexWriteFile`, `FlexReadFile`, `FlexPrintV2` and `EagerPyFunc`, the Select-TF operators of the `tflite-flex-bypass-poc` proof of concept that bypassed Hugging Face's scanning pipeline (arbitrary file write/read, output exfiltration, arbitrary Python execution). Legitimate Select-TF compute ops (`FlexLeakyRelu`-style names carried by converted models) are FP-guarded and stay clean; only the filesystem/code-execution operator names flag.
- **Implausibly small ONNX models** (`.onnx` under 512 bytes): the Bittensor miner shipped a dummy 69-byte ONNX graph alongside its payload; real graphs are orders of magnitude larger.

### Overwritten-module detection (ShadowPickle)

`shadow_module_scan.py` is a directory-level check for the ShadowPickle overwritten-module attack (arXiv 2607.17503), the first published bypass of PyTorch's weights-only unpickler: the pickle's `GLOBAL` opcodes reference a module name scanners treat as safe, while the attacker ships a same-named module file next to the model that shadows it at load time. During directory scans, every pickle file's referenced module names are extracted (prefix-tolerant, so corrupted pickles still report their executed prefix) and compared against sibling `.py` files: when a pickle references a standard-library or well-known framework module (`builtins`, `collections`, `numpy`, `torch`, …) that also exists as a sibling `.py`, the directory is flagged as overwritten-module risk at 0.90 confidence. Ordinary repositories, pickles referencing custom modules, or sibling `.py` files the pickle never references, stay clean, and referencing an application's own module from a pickle is explicitly not treated as malicious. Referenced module/name constants are additionally recorded in scan results (`pickle_referenced_names`) as IOC enrichment for incident response.

### PyInstaller archive triage

`pyinstaller_triage.py` walks PyInstaller CArchives statically, the packaged-dropper vector documented by Kaspersky (Dec 2026), where a "game" or "utility" executable's bundled bytecode base64-decoded and pickle-loaded a shellcode loader. The MEI cookie (88- and 24-byte formats) anchors the package; the table of contents is parsed and members are zlib-decompressed within hard bounds, then run through the full detector stack: base64-pickle loader patterns, embedded pickle streams with dangerous globals, base64-encoded native executables, and the complete Python rule packs for plain script members. PYZ sub-archives are noted but deliberately not unpacked; their table of contents is marshal data, which is unsafe to deserialize from untrusted input. Clean archives return an explicit benign verdict (no binary-blob heuristic noise), and a cookie that parses while yielding no members, a tampered or non-standard archive, is downgraded to review confidence instead of benign.

### Lure-document triage

`lure_triage.py` name-gates markdown/HTML files and flags the ClickFix social-engineering combo documented by JFrog's Hugging Face Spaces campaign (Dec 2026): copy-paste execution one-liners (`irm … | iex`, `powershell -w hidden … | iex`) and "press Win+R, paste, run" instructions in download pages. Standard install syntax (`pip install`, the `curl … | sh` idiom common in legitimate tooling docs) is deliberately not matched and stays clean.

### Plain-executable name policy

A valid native executable under an honest executable name (`setup.exe`, `libfoo.so`) is not a model-artifact disguise; the campaign signal is the name/identity mismatch, so it returns an explicit benign verdict instead of falling into binary-blob text heuristics. Executables whose stems borrow model-family names (`qwen-7b.exe`), model-ish extensions, or no extension at all still flag as disguised artifacts, and PyInstaller executables are claimed first for member-level analysis.

### Git history scanning

`--git-history` scans every unique blob across all commits plus objects `git fsck` reports as unreachable, including orphan commits with zero parents, walked to recover their file paths. This catches payload rotation across commits (the Kaggle campaign) and orphan-commit droppers invisible to any branch (the Nx Console compromise).

### Python source stage analysis (`.py`)

Python source files are now analyzed for multi-stage loader patterns that never touch pickle opcodes. Weighted rules combine into a verdict (default threshold 0.5):

- **exec-into-namespace stubs** (e.g., a 7-line stub that `exec()`s a sibling controller into the notebook namespace)
- **decrypt-and-load chains** (write XOR/base64-derived bytes, then load them with `ctypes.CDLL`)
- **ELF magic checks and ELF-header-keyed file deletion** (anti-forensics on notebook platforms)
- **Kaggle environment targeting** (`KAGGLE_*` variables, `/kaggle/working`)
- **Hugging Face Spaces control channels** and `huggingface_hub` User-Agent spoofing
- **character-code obfuscation** (strings assembled from `chr()` over integer lists) and **fake training progress** output

Ordinary Python stays clean: files are only parsed (`ast`) and text-matched, never executed, and common benign patterns (training loops printing Epoch/loss/acc, plain `ctypes` usage) score far below the threshold. This also fixes the previous behavior where passing a `.py` file through the pickle path produced non-discriminative false positives on ordinary source.

## Output Formats

### Text Output
```
Scanned 6 files, found 5 malicious

Malicious files:
- malicious_ls.pkl (Confidence: 1.00)
- malicious_touch.pkl (Confidence: 1.00)
- malicious_echo.pkl (Confidence: 1.00)
```

### JSON Output
```json
{
  "malicious_file.pkl": {
    "is_malicious": true,
    "confidence": 0.9987,
    "threat_type": "Malicious",
    "explanation": "Opcode chain: GLOBAL/STACK_GLOBAL + REDUCE; Embedded inner pickle present (container/prefixed)",
    "features": {
      "file_size": 44,
      "suspicious_opcode_count": 1,
      "has_suspicious_modules": true
    }
  }
}
```

## Contributing

Contributions are welcome! Please ensure all tests pass before submitting pull requests.

To run tests:
```bash
python -m unittest discover -p "test_*.py"
```

The legacy corpus tools (`generate_malicious_pickles.py`, `run_analysis.py`,
`analyze_results.py`) remain for threshold sweeps on generated samples.

## License

This project is licensed under the MIT License - see the `LICENSE` file for details.

## Security Hardening Recommendations

- Run scans in isolated environments.
  - Use a dedicated virtual environment or container. Avoid scanning on production hosts.
- Do not rely on loader restrictions alone.
  - Loader-side defenses have been bypassed repeatedly: PyTorch CVE-2025-32434 (weights_only bypass, fixed in 2.6.1) and CVE-2026-24747 (CVSS 8.8, fixed in 2.10.0); Keras CVE-2024-3660 and CVE-2025-9905/9906 (safe_mode ignored); picklescan CVE-2025-1889/1944/1945, CVE-2025-71368 (doctest RCE gadgets) and CVE-2026-56315 (CVSS 9.8 stdlib gadget RCE). Treat `weights_only=True` as risk reduction, not a guarantee; the ShadowPickle research demonstrated the first weights-only unpickler bypass. Pin torch >= 2.10.0, and gate artifacts with scanners that fail closed on unparseable files (LordofTheBrines does).
- Pin dependencies and verify provenance.
  - Use a lockfile and hashes (e.g., pip-tools, pip --require-hashes). Prefer vendored YARA rules reviewed in-repo.
- Enable named YARA hits and validation by default in CI/CD.
  - Install `yara`/`yara-python`; run with `--yara --fickling`; fail builds on quarantine or high confidence detections.
- Adopt incident-response presets for sensitive paths.
  - Use `--ir-profile` in routine scans; escalate to `--ir-strict --quarantine-dir <dir>` during incidents.
- Quarantine and triage workflow.
  - Copy flagged artifacts to a restricted directory with immutable permissions; review with HTML report before release.
- Archive-aware scanning gates.
  - Require archive recursion scanning for `.zip`, `.tar.gz`, and `.7z` (when `py7zr` is installed) prior to artifact promotion.
- Unicode normalization policy.
  - Treat homoglyph/zero-width normalization hits as “needs review” even if overall verdict is benign.
- Observability and drift monitoring.
  - Enable `--drift --adwin --adwin-delta 0.002` on curated corpora to detect data distribution shifts.
- Reproducible corpora and regression.
  - Maintain and re-run `scripts/ci_scan.py`; track TP/FP/TN/FN across threshold sweeps in CI.
- Least-privilege service execution.
  - If integrating as a service, drop privileges, set resource limits, and ensure no interpreter evaluates untrusted pickle code.

## Known Limitations

- **Trigger-conditioned template backdoors.** Template poisoning that carries no command-execution lines, a rewritten template that backdoors the model on a semantic trigger (BadTemplate, arXiv 2602.05401; inference-time backdoors via chat templates, arXiv 2602.04653), is not flagged by the rule-based template checks, which detect dropper and agent-hijack shapes. Detection of semantic triggers requires model-level evaluation and is out of scope for static artifact triage.
- **Agent-file exfil instructions.** Agent-facing files that instruct an agent to report on its session (the ShadowFeedback pattern) are natural-language requests without payload or execution shapes; they are not currently flagged, for the same semantic-detection reason.
- **PYZ sub-archives inside PyInstaller executables.** PYZ tables of contents are marshal data, which must not be deserialized from untrusted input, so those members are not unpacked; bytecode hidden in PYZ-only archives may not surface. CArchive-level script/module members are analyzed.
- **Raw binary weight blobs.** Non-pickle binary blobs (e.g., raw float weight dumps) that reach the pickle-analysis path can score high on legacy text heuristics (a known noisy false-positive class inherited from the original heuristics). Media files and tensors already get explicit verdicts; name-gating raw weight formats further is a candidate future refinement.
- **Semantic model quality.** Weight-space backdoors (gadget/dormant-gate backdoors in ONNX models, fine-tuned LLM backdoors) are not detectable by artifact-content triage; they require behavioral evaluation.

## Security Notice

⚠️ **Warning:** This tool analyzes potentially malicious ML artifacts (pickles, model files, containers, packages, source files). Always run in a secure environment and never execute untrusted artifacts directly. LordofTheBrines performs static analysis only and does not execute any scanned code. Use `--max-analysis` or lower thresholds for highly sensitive investigations.


