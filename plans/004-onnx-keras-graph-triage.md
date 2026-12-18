# Plan 004: Add ONNX and Keras graph-payload triage (ShadowLogic-style graph analysis)

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to
> the next step. If anything in the "STOP conditions" section occurs, stop
> and report; do not improvise. When done, update the status row for this
> plan in `plans/README.md`.
>
> **Drift check (run first)**: HEAD is `ad0d5a8` and intentionally stays
> there. Confirm the excerpts still match: `sed -n '92,100p' detector.py`
> (the tflite routing block) and `sed -n '56,70p' tflite_triage.py`. On
> mismatch, STOP.

## Status

- **Priority**: P2
- **Effort**: M-L
- **Risk**: MED (new verdict surface; the FP guards in the test plan are the safety net)
- **Depends on**: none
- **Category**: direction (detection coverage)
- **Planned at**: commit `ad0d5a8` (working tree equals the state pushed as `7a89d97` on the private v2.1 repo), 2026-12-18

## Why this matters

The scanner's ONNX coverage today is "implausibly tiny ONNX dummies"
(inside `tflite_triage.py`) and its Keras coverage is whatever the generic
ZIP/pickle path happens to find. The live attack class is one level up,
in the graph and its loading metadata: HiddenLayer's ShadowLogic research
(https://hiddenlayer.com/research/shadowlogic/) plants backdoors as
malicious operator subgraphs, and their 2026 releases added an IF-operator
backdoor signature; CVE-2025-1550 executes code during Keras model
loading through the `config.json` inside `.keras` archives even with
`safe_mode=True`; "repository sideloading" hides instructions in
`config.json` to load code from outside the repository being scanned; and
ModelAudit's ONNX scanner flags external-data paths that escape the model
directory (including via symlinks). None of these are pickle problems, so
the current scanner sees nothing. This plan adds an ONNX/Keras triage
module that does graph-level analysis when the `onnx` package is present
and conservative raw-byte checks when it is not, following the repo's
graceful-optional-dependency convention.

## Current state

Repository: `/home/user/workspace/repos/LordoftheBrines` (flat layout).
Standing rules: never commit, never push, HEAD stays `ad0d5a8`; no em
dashes (U+2014); the tool-attribution string must never appear in any file.
Optional dependencies degrade gracefully everywhere (yara falls back to
an emulator; sklearn falls back to a heuristic). The scanner must run
fully with zero third-party packages; `numpy` is present in all test
environments.

- Routing convention: `detector.py:scan_data` routes bytes through
  per-format modules. The TFLite/ONNX block (lines ~92-100) is the
  insertion point and the style exemplar:

```python
            # TFLite code-execution custom operators and tiny ONNX dummies.
            try:
                import tflite_triage
                if getattr(self.config, "enable_tflite_triage", True):
                    verdict = tflite_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as tf_e:
                logger.debug(f"TFLite triage skipped: {tf_e}")
```

- `tflite_triage.py`: `route_bytes(data, file_name, config) ->
  Optional[DetectionResult]` (line 56): returns a verdict for files it
  owns, `None` to fall through. It contains `_is_tflite(data, file_name)`
  and the tiny-ONNX dummy check. This is the module to model after.

- `config.py`: per-module toggles live near line 69-76
  (`self.enable_tflite_triage = True` at line 76) and are echoed in the
  config `to_dict` near line 221.

- Native-magic validation already exists: `artifact_triage.py`
  magic-checks ELF/PE/Mach-O headers (search for `e_lfanew` and `PE\x00\x00`)
  and `npy_triage.py` validates ELF class/encoding bytes and Mach-O
  cputype/filetype. Reuse those validators by importing the helper
  functions rather than re-implementing magic checks (read those files
  first and use their public helpers; if the helpers are private (leading
  underscore), import them anyway, this codebase treats a single-package
  flat layout as internal API).

- `safetensors_triage.py` is the docstring/style exemplar for a new
  triage module (module docstring with campaign references,
  `logger = logging.getLogger("lordofthebrines.<name>_triage")`).

- ONNX files are protobuf: `main.py` lists `.onnx` in the supported
  extensions (line 25). ONNX graphs reference external data via string
  fields; `If`/`Loop`/`Scan` operators carry subgraphs in GRAPH-typed
  attributes; `domain` distinguishes standard `ai.onnx` ops from custom
  ops. `.keras` archives are ZIPs containing `config.json`,
  `metadata.json` and weight shards.

- Suite: `python3 -m unittest discover -p "test_*.py"` currently `OK`
  (188+ tests). The `onnx` package may not be installed in any of the
  seven matrix venvs; check with
  `for py in ... ; do $py -c "import onnx" 2>/dev/null && echo yes; done`.
  Deep-graph tests must `skipUnless` on its presence; raw-byte-tier tests
  must run everywhere.

## Commands you will need

| Purpose | Command | Expected on success |
|---|---|---|
| Full suite | `cd /home/user/workspace/repos/LordoftheBrines && python3 -m unittest discover -p "test_*.py"` | `OK` |
| New class | `python3 -m unittest test_late2026_campaigns.TestOnnxGraphTriage -v` | all pass (deep tests skip cleanly when onnx absent) |
| Install onnx (test venv only, NOT a repo dependency) | `pip install onnx onnxruntime 2>/dev/null \|\| pip install onnx` | importable; onnxruntime is NOT required, do not depend on it |
| 3.8 gate | `/tmp/venv38/bin/python -m py_compile onnx_triage.py detector.py config.py test_late2026_campaigns.py` | exit 0 |
| Matrix | the 7-venv loop from plan 001 | 7 x OK (skips allowed and counted) |

## Suggested executor toolkit

- ONNX protobuf reference: the `onnx` Python package's `onnx.load`,
  `onnx.ModelProto`, `onnx.NodeProto` (fields `op_type`, `domain`,
  `attribute`, `input`, `output`) and `onnx.AttributeProto` (attribute
  types include GRAPH, GRAPHS). Reading
  https://onnx.ai/onnx/api/initializer.html is enough for this plan.
- Keras `.keras` v3 archive layout: ZIP with `config.json` at root.

## Scope

**In scope**:
- `onnx_triage.py` (create)
- `detector.py` (one routing block after the tflite block)
- `config.py` (one enable flag + to_dict entry)
- `test_late2026_campaigns.py` (append `TestOnnxGraphTriage`)
- `README.md` (extend the TFLite/ONNX paragraph in the detection-capabilities section; no test-count edits needed if you add no green-path-only tests... you WILL add tests, so update counts exactly as they land)
- `plans/README.md` (status row)

**Out of scope**:
- `tflite_triage.py` (leave its tiny-ONNX dummy check intact; the new
  module runs before it and must return None for files it does not own)
- Any change to pickle/extractor/ensemble layers
- Training-time or inference-time analysis; static graph inspection only
- `.h5` legacy Keras format (deferred; only `.keras` v3 archives here)

## Git workflow

Standing rule: NEVER commit, NEVER push; HEAD stays `ad0d5a8`.

## Steps

### Step 1: The triage module skeleton

Create `onnx_triage.py` with:

```python
"""
ONNX and Keras graph-payload triage for LordofTheBrines.

Catches the class of attacks that live in the computational graph or
its loading metadata rather than in a pickle stream: ShadowLogic-style
malicious operator subgraphs (HiddenLayer), IF-operator backdoor
signatures, embedded native executables inside initializer tensors,
custom-domain operators, external-data references that escape the model
directory (the ModelAudit checks), Keras config.json Lambda-layer and
code-execution vectors (CVE-2025-1550 and the safe_mode bypasses
CVE-2025-9905/9906) and repository sideloading.

Deep graph analysis needs the optional `onnx` package; without it the
module degrades to conservative raw-byte checks, mirroring the
yara_detector emulator pattern.

Static, execution-free analysis only.

References:
    https://hiddenlayer.com/research/shadowlogic/
    https://docs.hiddenlayer.ai/docs/products/supply-chain/releasenotes.md
"""
```

API (mirror `tflite_triage.py`):

```python
def route_bytes(data: bytes, file_name: str, config: Optional[Config] = None) -> Optional[DetectionResult]:
```

Routing rules inside `route_bytes`:
- `.keras` or `.h5` extension, or ZIP magic `PK\x03\x04` with a
  `config.json` first member and the extension not otherwise claimed:
  Keras path (Step 4).
- `.onnx` extension, or ONNX protobuf heuristic (file starts with a
  plausible ModelProto: first byte is a field tag 0x08 (field 1 varint)
  followed by ir_version, common values bytes 0x08 0x03 through 0x08
  0x09; plus the byte pattern `ai.onnx` appearing in the producer/opcode
  strings): ONNX path (Steps 2-3). When the heuristic is uncertain,
  return None (never claim a file you cannot parse; the generic pipeline
  still scans it).
- Everything else: return None.

### Step 2: ONNX deep analysis (requires the optional `onnx` package)

Wrap the entire deep path in a `try: import onnx` with a module-level
`_HAS_ONNX` computed lazily per call (import inside the function; do not
crash when absent).

Implement `_analyze_onnx_graph(graph, file_name) -> tuple` recursively
(handling `If`/`Loop`/`Scan` GRAPH attributes via
`onnx.helper.get_attribute_value` or direct `attr.g`/`attr.graphs`
fields) collecting findings:

1. CUSTOM-DOMAIN OPERATORS: any node with `domain` set to a non-empty
   value other than `ai.onnx`, `ai.onnx.ml`, `ai.onnx.training`:
   finding "custom-operator" (review severity; custom ops can be
   anything at load time).
2. SHADOWLOGIC SIGNATURES: inside `If` (or `Loop`/`Scan`) subgraphs, a
   node whose `op_type` or `name` matches shell/execution tokens
   (`system`, `exec`, `popen`, `subprocess`, `runcode`, `eval`) or whose
   attributes/initializer tensors referenced by the subgraph contain
   them: finding "if-backdoor-signature" (malicious tier).
3. INITIALIZER PAYLOADS: for every `graph.initializer`, take
   `tensor.raw_data` and run the existing native-magic validation (the
  ELF/PE/Mach-O validators imported from `npy_triage`/`artifact_triage`):
  a validated executable header is finding "initializer-native-payload"
  (malicious tier, 0.95).
4. EXTERNAL-DATA ESCAPES: for initializers/Constants with
   `data_location == EXTERNAL` and a non-empty `external_data` key/value
   set, the `location` value containing `..`, starting with `/` or
   drive-letter absolute paths, or containing a URL scheme
   (`http://`, `https://`, `file://`): finding "external-data-escape"
  (review tier 0.5 when merely `..`-relative, malicious 0.8 when a URL
   or absolute path: loading from outside the scanned repo is the
   sideloading vector).

Severity aggregation inside `route_bytes`: any malicious-tier finding →
`DetectionResult(is_malicious=True, confidence=0.95, threat_type="Malicious",
explanation="; ".join(findings))`; review-tier findings only →
`is_malicious=False, confidence=0.50, threat_type="Review"` with an
explanation listing findings. Clean parse with zero findings → explicit
benign verdict `is_malicious=False, confidence=0.95,
threat_type="Benign"` (own the file; it is an ONNX model we fully
inspected). On `onnx` parse failure of a claimed `.onnx` file →
fail-closed review `0.50` with explanation "ONNX parse error".

### Step 3: ONNX raw-byte tier (no dependencies)

Runs when `onnx` is not importable, on files claimed by the routing
heuristic; conservative checks only, every hit review-or-malicious:
1. Native-executable magic inside the file at any offset, using the same
   validated magic helpers (PE validation via `MZ` + `e_lfanew` +
   `PE\x00\x00`; ELF magic + class/data-encoding bytes; Mach-O magic +
   cputype/filetype): malicious 0.95.
2. `b"http://"` / `b"https://"` occurrences in the file (count > 3 as
   finding; single occurrences are common in producer metadata):
   review 0.5.
3. `b"ai.onnx"` absent but `.onnx` extension present: review 0.5
   "not a parseable ONNX model" (fail-closed, consistent with the
   repo's parse-error philosophy).
Never confident-benign on the raw tier (without a parse you cannot
vouch for the graph): raw-tier clean files get review-tier 0.5 with
"deep graph analysis unavailable (install onnx for full inspection)".

### Step 4: Keras `.keras` path

`route_bytes` Keras branch:
- Open `zipfile.ZipFile(io.BytesIO(data))`; read `config.json` (present
  in every v3 archive; absent → fall through, return None).
- Findings on the parsed JSON (plain `json.loads`):
  1. LAMBDA LAYERS: any layer object whose `class_name` is `"Lambda"`
     or whose config dict contains a key `"lambda"` or
     `"function"`/`"code"` fields inside a Lambda config: review 0.5
     "Lambda layer present; Keras Lambda layers execute arbitrary code
     at load time (CVE-2025-9905/9906 class)". If the Lambda config
     carries inline `code`/`function` strings containing exec/eval/
     import tokens: malicious 0.9.
  2. REPOSITORY SIDELOADING: string values anywhere in the config
     (walk recursively) that are file paths or URLs used as load
     sources (keys named like `path`, `source`, `load_from`,
     `weights_path`, `custom_object_path` or any string value starting
     with `http://`, `https://`, `/`, `file://`, or containing `../`):
     review 0.6 "config.json references external code/weight sources".
  3. CVE-2025-1550 shape: `config.json` containing
     `"module"`/`"class_name"` pairs resolving to `Lambda`,
     `BaseImageLayer`-like custom classes with `custom_objects`
     entries, or any `"lambda"` key at model level: covered by finding
     1; treat presence of BOTH `custom_objects` and any callable-looking
     entry as review 0.5 minimum.
- Clean config: explicit benign 0.95 (fully inspected archive config).
- ZIP read failure on a `.keras` file: review 0.5 fail-closed.

### Step 5: Wire into detector and config

In `detector.py`, immediately after the tflite block (excerpt in Current
state), add the identical-shape block:

```python
            # ONNX graph payloads and Keras config sideloading.
            try:
                import onnx_triage
                if getattr(self.config, "enable_onnx_triage", True):
                    verdict = onnx_triage.route_bytes(data, file_name, self.config)
                    if verdict is not None:
                        return verdict
            except Exception as onx_e:
                logger.debug(f"ONNX triage skipped: {onx_e}")
```

In `config.py`: add `self.enable_onnx_triage = True` next to line 76 and
the matching key in the `to_dict` near line 221.

IMPORTANT ordering note: place the new block BEFORE the tflite block if
and only if the tiny-ONNX dummy check in `tflite_triage.py` would claim
the same files; verify by reading `_is_tflite` and the dummy check.
If `tflite_triage` only claims `.tflite`/`.tflm` and tiny `.onnx`, putting
the new block first is correct (it fully parses real ONNX files and
returns None for dummies only when unparseable). Confirm with a targeted
probe: scan a 32-byte file named `model.onnx` and check which module
answers.

**Verify**: `python3 - <<'EOF'
from onnx_triage import route_bytes
assert route_bytes(b"not a model", "x.txt") is None
assert route_bytes(b"\x80\x02}q\x00.", "b.pkl") is None
print("ROUTING OK")
EOF`
→ `ROUTING OK`, plus full suite still `OK` (routing must not steal files
from existing paths; watch the artifact_triage and tflite tests).

### Step 6: Fixtures and tests

Append `TestOnnxGraphTriage` to `test_late2026_campaigns.py`. Fixture
builders live in the test module itself:

- `_build_onnx_if_backdoor()` (requires `onnx`): construct with the onnx
  API a minimal model: one Input, one If node with a bool condition
  initializer and two subgraphs where the then-branch contains a node
  named `system_exec_payload` with `op_type` `"Not"` (validity of the
  math does not matter, only the graph structure) and a Constant
  initializer; serialize with `onnx.SerializeToString`.
- `_build_onnx_external_escape()` (requires `onnx`): an initializer with
  `data_location = EXTERNAL` and external_data `location =
  "../../evil.weights"`.
- `_build_onnx_clean()` (requires `onnx`): minimal Add graph.
- Raw-tier fixtures (no onnx needed): `b"\x89ELF..."`-style validated ELF
  bytes (reuse however `test_campaign_detection.py` builds ELF fixtures;
  search for `ELF` magic builders there and reuse them) wrapped at offset
  16 inside a fake `.onnx` (prepend `b"\x08\x03ai.onnx"` so the routing
  heuristic claims it).
- Keras fixtures: `zipfile`-built archives with a `config.json`
  containing `{"class_name": "Lambda"}`; a clean config
  `{"class_name": "Sequential"}`; a sideload config with
  `"weights_path": "http://evil/x.h5"`.

Tests (deep ones under `@unittest.skipUnless(_onnx_available(), ...)`):
1. clean ONNX → benign, confidence >= 0.9 (skipUnless onnx)
2. IF-backdoor → malicious (skipUnless onnx)
3. external `..` escape → review, not malicious, confidence 0.5 (skipUnless onnx)
4. URL external escape → malicious (skipUnless onnx)
5. custom-domain op → review (skipUnless onnx)
6. raw-tier ELF-in-onnx → malicious (always runs)
7. raw-tier clean `.onnx` without onnx package → if onnx IS present in
   the environment this asserts the deep-clean benign path instead;
   write it as two tests, one skipUnless onnx present, one skipIf present
8. Keras Lambda → review; Keras Lambda with inline code tokens →
   malicious; clean Keras → benign; sideload URL → review 0.6 (always run)
9. FP guard: a `config.json` mentioning the word "lambda" in a docstring
   key or a layer named `LambdaFree` must NOT flag (assert clean review
   or benign).

**Verify**: `python3 -m unittest test_late2026_campaigns.TestOnnxGraphTriage -v` → all pass (skips counted); full suite `OK`; matrix 7 x `OK`.

### Step 7: README paragraph

Extend the existing TFLite/ONNX paragraph in the detection-capabilities
section (search for "TFLite code-execution custom operators and tiny ONNX
dummies" context or the `tflite_triage` mention) with a concise
description of the new module: deep graph analysis (IF/Loop/Scan subgraph
signatures, custom-domain operators, initializer native payloads,
external-data escapes), the Keras config rules (Lambda layers, CVE-2025-1550,
repository sideloading), and the no-dependency raw tier. Update the test
counts exactly as they land (recount with
`for f in test_*.py; do grep -c "def test" $f; done` and make the three
README occurrences consistent). Standing README rules: no em dashes,
banner byte-identical (check as in plan 002 Step 8).

## Test plan

- `TestOnnxGraphTriage` with the 9+ cases above, half under skipUnless.
- Suite and 7-venv matrix green; on environments without onnx the deep
  tests must SKIP, not fail.
- Cross-check no routing regressions: the tflite and artifact_triage
  tests unchanged.

## Done criteria

Machine-checkable. ALL must hold:

- [ ] `python3 -m unittest discover -p "test_*.py"` → `OK` with the new class present
- [ ] `python3 - <<'EOF'` probe: `from onnx_triage import route_bytes; assert route_bytes(b"{}", "x.json") is None` exits 0
- [ ] `grep -n "enable_onnx_triage" config.py | wc -l` returns 2 (flag + to_dict)
- [ ] Matrix 7 x OK (skips permitted)
- [ ] `/tmp/venv38/bin/python -m py_compile onnx_triage.py` exit 0
- [ ] No em dashes, no tool-attribution string in any new/edited file
- [ ] No files outside the in-scope list modified; nothing committed/pushed
- [ ] `plans/README.md` status row updated

## STOP conditions

Stop and report back if:

- The ONNX routing heuristic claims files currently owned by
  `artifact_triage.py` (bare-executable checks) or the zip-inner pickle
  path, and a simple ordering fix (return None earlier) does not resolve
  it.
- `onnx` cannot be installed into ANY test venv (then raw-tier-only
  coverage is the deliverable; report that the deep tier is untested
  rather than claiming it works).
- Building the IF-backdoor fixture with the onnx API turns out to need
  `onnx.helper` internals that behave differently across onnx versions;
  pin the fixture to one onnx version and note the constraint instead of
  fighting all versions.
- Any benign ONNX model you fetch from the test environment (none are
  bundled; do NOT download); if you find yourself wanting network
  fixtures, STOP: fixtures are synthesized, not downloaded.

## Maintenance notes

- The ShadowLogic signature list will age; keep token lists in module
  constants at the top of `onnx_triage.py` so researchers can extend
  them without touching logic.
- When ONNX adds new control-flow operators, extend the subgraph
  recursion set (currently If/Loop/Scan).
- Reviewers should scrutinize the Keras recursive config walk for FP
  risk: config.json legitimately contains long paths; the URL/absolute
  path test must stay on string prefixes, not substring matches.
- Deferred: `.h5` legacy Keras, TensorRT `.engine`/`.plan`, MOJO
  (HiddenLayer added it Dec 2026), and ONNX Runtime session-level checks.
