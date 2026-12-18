# Plan 002: Add SARIF and AIBOM outputs and replace the mock ensemble with a real backend

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report; do not improvise. When done, update the status row for this plan
> in `plans/README.md`.
>
> **Drift check (run first)**: HEAD is `ad0d5a8` and intentionally stays
> there (no commits in this repo). Confirm the excerpts below still exist:
> `grep -n "Default to benign" detector.py` (must return nothing if plan
> 001 landed; the main.py and ensemble.py excerpts below must still match).
> On mismatch, STOP.

## Status

- **Priority**: P1
- **Effort**: M-L
- **Risk**: MED (touches ensemble voting; the suite's verdict assertions are the safety net)
- **Depends on**: none (plan 003 consumes its outputs)
- **Category**: dx | tech-debt
- **Planned at**: commit `ad0d5a8` (working tree equals the state pushed as `7a89d97` on the private v2.1 repo), 2026-12-18

## Why this matters

Two credibility gaps. First, output: the CLI can emit text, JSON or HTML,
but no SARIF (the format GitHub code scanning and every CI platform
ingest) and no machine-readable artifact inventory. HiddenLayer's December
2026 supply-chain release added AIBOM fields (model PURL, publisher,
sizes, overall severity) as product features
(https://docs.hiddenlayer.ai/docs/products/supply-chain/releasenotes.md);
open-source scanners have nothing equivalent, and SARIF is what makes the
scanner installable as a CI gate (plan 003 depends on it).

Second, honesty of the ensemble: `ensemble.py` loads six named "models"
(gradient_boosting, random_forest, neural_network, ml_detector,
bayesian_detector, yara) but the first three plus several more all execute
the identical `_mock_predict` rule function, so the weighted vote is one
rule set counted six times. The README advertises a "calibrated model
ensemble". Replacing the mock members with one genuine, serialized
classifier (plus the existing rule engine, Bayesian vote and YARA vote)
makes the claim true and the vote meaningful.

## Current state

Repository: `/home/user/workspace/repos/LordofTheBrines` (flat layout).
Standing rules: never commit, never push, HEAD stays `ad0d5a8`; no em
dashes (U+2014) in any created or edited file; the tool-attribution string must
never appear in any file. Optional dependencies degrade gracefully
(examples: `yara_detector.py` falls back to `_emulate_picklerules` when
yara-python is missing; `ml_detector.py` falls back to a heuristic when
sklearn is missing). Follow that convention: the scanner must run fully
with zero third-party packages installed.

- `main.py`: CLI. Output formats are chosen by `-f/--format` with
  `choices=["text", "json", "html"]` (line 132). Writing happens in two
  mirrored blocks (with `--output` at ~line 478, without at ~line 494):

```python
        if args.format == "json":
            with open(args.output, "w") as f:
                json_results = {
                    path: result.to_dict() for path, result in results.items()
                }
                json.dump(json_results, f, indent=2)
        elif args.format == "html":
            out_path = args.output or "report.html"
            _write_html_report(out_path, results, entropy_segments=args.entropy_segments, entropy_zscore=args.entropy_zscore)
            print(f"Wrote HTML report to {out_path}")
```

- `result.py`: `DetectionResult` dataclass (fields: `file`,
  `is_malicious`, `confidence`, `threat_type`, `explanation`,
  `feature_importances`, `features`, `execution_trace`,
  `threat_intelligence`, `scan_time_ms`) with `to_dict()`.

- `ensemble.py`: the mock problem. `_load_models` (line 30) creates one
  dict per configured name from `config.model_ensemble_weights`:

```python
        model_weights = self.config.model_ensemble_weights
        
        for model_name, weight in model_weights.items():
            if weight > 0:
                self.models[model_name] = self._create_mock_model(model_name)
```

  and every model is scored by the same `self._mock_predict(model,
  features)` call inside `predict()` (line ~140). `predict()` then
  combines: mock-model votes (weighted), the `SimpleMLDetector` anomaly
  vote (weight `ml_detector`), the `NaiveBayesPickle` vote (weight
  `bayesian_detector`), and votes `is_malicious = weighted_sum >= 0.5`.

- `config.py`: line 101:

```python
        self.model_ensemble_weights = {
            "gradient_boosting": 1.0,
            "random_forest": 0.8,
            "neural_network": 0.6,
            "ml_detector": 0.5,
            "bayesian_detector": 0.4,
            "yara": 0.6,
        }
```

- `ml_detector.py`: `FEATURE_KEYS` list (line 8) defines the numeric
  feature vector and `_extract_vector` appends 7 boolean indicators;
  `SimpleMLDetector.predict_score` uses sklearn if importable, else a
  heuristic.

- `test_core.py` has CLI/config tests; `test_late2026_campaigns.py` holds
  campaign and audit classes. Suite is 188 tests (more if plan 001 landed)
  and must stay green.

## Commands you will need

| Purpose | Command | Expected on success |
|---|---|---|
| Full suite | `cd /home/user/workspace/repos/LordoftheBrines && python3 -m unittest discover -p "test_*.py"` | `OK` |
| One module | `python3 -m unittest test_late2026_campaigns.TestSarifAibomOutput -v` | all new tests pass |
| CLI SARIF smoke | `python3 main.py /tmp/smoke_mal.pkl -f sarif -o /tmp/out.sarif && python3 -m json.tool /tmp/out.sarif > /dev/null` | exit 0 both |
| 3.8 syntax gate | `/tmp/venv38/bin/python -m py_compile sarif_report.py aibom_report.py model_weights.py train_model.py main.py ensemble.py ml_detector.py config.py` | exit 0 |
| Full matrix | the 7-venv loop from plan 001 | 7 x OK |

## Suggested executor toolkit

- If available, load the `office` skill only if you choose to eyeball JSON
  reports in a spreadsheet; not required.
- SARIF 2.1.0 spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
  (only the subset in the steps below is needed).
- CycloneDX 1.6 spec: https://cyclonedx.org/docs/1.6/json/ (component +
  properties subset only).

## Scope

**In scope**:
- `sarif_report.py` (create), `aibom_report.py` (create)
- `model_weights.py` (create), `train_model.py` (create),
  `models/rule_weights.json` + `models/logistic_v2.json` (create; the
  `models/` directory is new)
- `main.py` (format choices + two write blocks + help text)
- `ensemble.py` (member construction and predict wiring)
- `ml_detector.py` (load logistic coefficients as the primary scorer)
- `config.py` (weights dict keys)
- `test_late2026_campaigns.py` (append test class)
- `plans/README.md` (status row)

**Out of scope**:
- `detector.py`, `extractor.py`, all triage modules, `rules/*.yar`.
- The README's marketing copy beyond the two specific claims updated in
  Step 8 (a later plan may rewrite the outputs section).
- Any network calls (training runs offline on generated fixtures).

## Git workflow

Standing rule: NEVER commit, NEVER push; HEAD stays `ad0d5a8`. Leave all
changes as working-tree modifications.

## Steps

### Step 1: SARIF report module

Create `sarif_report.py`:

```python
"""
SARIF 2.1.0 output for LordofTheBrines scan results, compatible with
GitHub code scanning ingestion.

Static, execution-free analysis only.
"""
```

Public API: `build_sarif(results: dict) -> dict` where `results` is the
`{path: DetectionResult}` map the CLI already produces.

Structure (minimal GitHub-compatible SARIF):
- `{"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json", "version": "2.1.0", "runs": [ ... one run ... ]}`
- `runs[0].tool.driver`: `{"name": "LordofTheBrines", "informationUri": "https://github.com/packetmaven/LordofTheBrines", "rules": [...]}`
- Rule catalog: define a module-level `RULE_CATALOG` list of
  `(rule_id, description)` tuples covering the verdict families, e.g.
  `LOTB001` malicious pickle/GLOBAL-chain, `LOTB002` EOP parse-fault,
  `LOTB003` container/format triage hit (npy/gguf/safetensors/
  pyinstaller/artifact), `LOTB004` template/agent-config poisoning,
  `LOTB005` package/source-stage loader, `LOTB006` review-tier
  (analysis error or unknown-module cap), `LOTB100` clean. Every result
  references exactly one rule id via a helper `rule_for(result)` that
  maps `result.threat_type` + feature flags to a rule; default `LOTB100`.
- `runs[0].results`: one entry per scanned file:
  `{"ruleId": ..., "level": "error" if result.is_malicious else ("warning" if result.confidence >= 0.5 and result.threat_type not in ("Benign",) else "note"), "message": {"text": result.explanation}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": result.file}}}]}`.
  Round `result.confidence` into the message text as a prefix like
  `"[confidence 0.99] "`.
- No timestamps (keeps output deterministic and testable).

**Verify**: `python3 - <<'EOF'
from sarif_report import build_sarif
from result import DetectionResult
s = build_sarif({"a.pkl": DetectionResult(file="a.pkl", is_malicious=True, confidence=0.99, explanation="x")})
assert s["version"] == "2.1.0" and s["runs"][0]["results"][0]["level"] == "error"
assert s["runs"][0]["tool"]["driver"]["name"] == "LordofTheBrines"
print("STEP 1 OK")
EOF`

### Step 2: AIBOM report module

Create `aibom_report.py` with `build_aibom(results: dict, root: str = ".") -> dict`
emitting CycloneDX 1.6 JSON:
- `{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": {"type": "application", "name": "LordofTheBrines"}}, "components": [...]}`
- One component per scanned file: `{"type": "file", "name": basename, "properties": [...]}`
  with properties `lotb:fileSize` (`result.features.get("file_size")`),
  `lotb:sha256` (`result.features.get("sha256_hash")`), `lotb:verdict`
  (malicious/benign/review), `lotb:confidence`, `lotb:format`
  (from `result.features` if a triage module recorded one, else the file
  extension), and `lotb:severity` = "critical" when malicious,
  "high" when review-tier (confidence 0.4-0.6 non-benign), else "none".
  Use `{"name": ..., "value": str(...)}` property objects.
- `purl`-style property `lotb:modelPurl` = `pkg:generic/<basename>` for
  model-format extensions (`.pkl .bin .pt .pth .ckpt .gguf .safetensors
  .onnx .tflite .npy .npz .joblib`) only.

**Verify**: same style as Step 1: build for one result, assert `bomFormat`,
`specVersion`, component name, and that a malicious result carries
`lotb:severity` = "critical".

### Step 3: CLI wiring

In `main.py`: add `"sarif"` and `"aibom"` to the `-f` choices list (line
132) and extend BOTH mirrored write blocks (the `args.output` branch at
~line 478 and the stdout branch at ~line 494) with:

```python
        elif args.format == "sarif":
            from sarif_report import build_sarif
            payload = build_sarif(results)
            with open(args.output, "w") as f:
                json.dump(payload, f, indent=2)
```

and an analogous `aibom` branch. For the no-`--output` stdout path, print
the JSON to stdout instead of writing a file. Update the `-f` help string
to mention all five formats.

**Verify**: `python3 main.py /tmp/smoke_mal.pkl -f sarif -o /tmp/out.sarif && python3 -m json.tool /tmp/out.sarif > /dev/null && echo SARIF-OK` → prints `SARIF-OK`. Repeat with `-f aibom -o /tmp/out.bom.json`.

### Step 4: Trainable logistic model (offline trainer)

Create `model_weights.py`:

```python
"""
Pure-Python logistic-regression scorer for pickle feature vectors.

Coefficients live in models/logistic_v2.json (trained offline by
train_model.py); runtime needs only the stdlib. When the artifact is
missing, callers fall back to the rule engine only.
"""
```

- `FEATURE_ORDER`: a fixed list of feature names, exactly the union of
  `ml_detector.FEATURE_KEYS` and the 7 boolean indicators appended by
  `ml_detector._extract_vector`. Import both from `ml_detector` so the
  order can never drift.
- `load_model(path="models/logistic_v2.json") -> Optional[dict]` returning
  `{"coef": [...], "intercept": float}` or None on any failure.
- `predict_proba(model: dict, features: dict) -> float`: standard logistic
  `sigmoid(intercept + sum(coef_i * x_i))` over `_extract_vector(features)`;
  never raises (returns 0.5 on any internal problem).

Create `train_model.py` (repo root, offline CLI):
- Generates a labeled training corpus programmatically, reusing the test
  modules' fixture generators: import `test_late2026_campaigns` and
  `test_campaign_detection`, walk the module namespace for the byte
  fixture constants and generator functions the tests use (the modules
  define module-level payloads such as `CONTROLLER_SOURCE`,
  `GLASSWORM_LOADER`, `POISONED_TEMPLATE_TIMDEDID`, and the test classes
  build pickle bytes inline). To stay robust, ALSO generate parametric
  families: for every dangerous module in
  `extractor._WILDCARD_DANGEROUS_MODULES`, build p2 GLOBAL payloads
  (reuse the byte shape from plan 001 / `TestOpcodeLayerAudit`); for
  benign families, build dicts, numpy-free `_codecs.encode` chains and
  `builtins.set` calls. Label by the CURRENT scanner's `ensemble` verdict
  BEFORE your changes: malicious fixtures must score malicious; benign
  families must score benign. If any generated benign family scores
  malicious, exclude it and log a warning (do not fix the ensemble here).
- Fit logistic regression with sklearn if available (calibrated with
  `sklearn.calibration.CalibratedClassifierCV`), else implement plain
  gradient descent (1000 iterations, lr 0.1) on standardized features
  (store the mean/std in the artifact too, or skip standardization and
  train on raw values; either way the artifact must be self-describing
  with a `"standardize": [means, stds]` field or `"standardize": null`).
- Write `models/logistic_v2.json` with `{"version": 2, "coef": [...],
  "intercept": ..., "standardize": ..., "feature_order": [...],
  "train_sha": ...}`. Fixed seed 20261218 everywhere. Train on ~2000
  generated samples, hold out 20%, log accuracy and AUC; require
  accuracy >= 0.97 and AUC >= 0.98 on the holdout or the script exits 1.

**Verify**: `python3 train_model.py` → exits 0, prints holdout metrics
meeting the thresholds, `models/logistic_v2.json` exists and passes
`python3 -m json.tool`.

### Step 5: Honest ensemble membership

In `ensemble.py`:
- Keep `_mock_predict` as the rule engine but stop pretending it is six
  models. Rework `_load_models` to construct exactly these members:
  `rule_engine` (the current rule logic, one member), `logistic`
  (scores via `model_weights.predict_proba`, votes malicious when
  `prob >= 0.5`), and keep the existing `ml_detector` (anomaly) and
  `bayesian_detector` votes plus the YARA member as they are wired today.
- Update `config.py` weights dict keys to match:

```python
        self.model_ensemble_weights = {
            "rule_engine": 1.0,
            "logistic": 0.8,
            "ml_detector": 0.5,
            "bayesian_detector": 0.4,
            "yara": 0.6,
        }
```

- `predict()` structure stays the same (weighted vote, `weighted_sum >= 0.5`),
  with one addition: when `model_weights.load_model()` returns None
  (artifact missing), the logistic member must contribute vote 0 with
  weight 0 (skip it), never crash.
- `get_top_explanations` and `_get_mock_feature_importance` keep working;
  rename only the model-dict keys that map to the weights dict.

The critical invariant: every existing test's expected verdicts (malicious
fixtures malicious, benign controls benign, review-tier fixtures at
review) must be unchanged. The rule engine still dominates the vote at
weight 1.0 with the logistic member reinforcing; if any verdict flips,
STOP (see STOP conditions).

**Verify**: full suite → `OK`. Then `python3 - <<'EOF'
import io, pickle
import numpy as np
from detector import LordofTheBrines
from config import Config
det = LordofTheBrines(Config())
buf = io.BytesIO(); pickle.dump(np.float32(0.5), buf, protocol=2)
assert not det.scan_data(buf.getvalue(), "b.pkl").is_malicious
gadget = b"\x80\x02cdoctest\ndebug_script\nX\x0e\x00\x00\x00" + b'print("PWNED")' + b"\x85R."
assert det.scan_data(gadget, "m.pkl").is_malicious
print("ENSEMBLE OK")
EOF` → prints `ENSEMBLE OK`.

### Step 6: ml_detector primary scorer

In `ml_detector.py`, `SimpleMLDetector.predict_score`: before the sklearn
and heuristic paths, try `model_weights.load_model()`; if present and the
feature vector has no NaNs, return `predict_proba`. Keep the sklearn and
heuristic paths as fallbacks. No behavioral change is required for
verdicts (this only refines an auxiliary vote), but the function must
never raise.

**Verify**: `python3 -m unittest test_core -v 2>&1 | tail -1` → `OK`.

### Step 7: Tests

Append `TestSarifAibomOutput` to `test_late2026_campaigns.py`:
1. SARIF of a mixed result set (build two `DetectionResult`s directly)
   validates: version, one run, levels map correctly (error/warning/note),
   every result has a ruleId present in the driver's rules list.
2. SARIF end-to-end: scan the doctest gadget bytes, build SARIF, assert
   the result level is "error" and message starts with `[confidence `.
3. AIBOM end-to-end: malicious result carries severity critical and a
   `lotb:modelPurl` for `model.pkl`; a `.py` file carries no purl.
4. Logistic model: `model_weights.load_model()` returns a dict; scoring a
   gadget-feature dict yields prob > 0.7; scoring a plain-dict feature
   vector yields prob < 0.3. If `models/logistic_v2.json` is absent,
   these assert the None-fallback path instead (use
   `unittest.skipUnless(os.path.exists("models/logistic_v2.json"), ...)`
   and keep a separate always-run test asserting load_model returns None
   gracefully for a nonexistent path).
5. Ensemble honesty: `ens.models` keys == {"rule_engine", "logistic",
   "ml_detector", "bayesian_detector", "yara"} and no key named
   `gradient_boosting` remains.

**Verify**: `python3 -m unittest test_late2026_campaigns.TestSarifAibomOutput -v` → all pass; full suite → `OK`.

### Step 8: README claim fixes (minimal)

In `README.md`, make exactly two edits:
1. Where the testing section or capabilities mention the ensemble as six
   models, describe it accurately: "a rule engine, a calibrated logistic
   model, a Bayesian vote, an anomaly detector and a YARA vote".
2. Add "SARIF (GitHub code scanning compatible) and CycloneDX AIBOM" to
   the output-format list where `text, json, html` is described.
Keep README style rules: no em dashes, counts must match reality (do not
touch test-count claims beyond what your new tests change; if the suite
grew by your 5-8 tests, update the three occurrences of the count string
the same way plan-001 style edits did; verify with
`python3 -m unittest discover -p "test_*.py" 2>&1 | grep -c "^Ran\|FAIL"`).

**Verify**: `grep -n "SARIF" README.md | head -1` shows the new text; the
banner-equality and no-em-dash checks from the repo's standing QA still
pass:
`python3 - <<'EOF'
import re, importlib.util, sys
spec = importlib.util.spec_from_file_location("main", "main.py"); m = importlib.util.module_from_spec(spec); sys.modules["main"] = m; spec.loader.exec_module(m)
readme = open("README.md").read()
assert re.search(r"```text\n(.*?)\n```", readme, re.DOTALL).group(1) == m.ASCII_BANNER.rstrip("\n")
assert "\u2014" not in readme
print("README OK")
EOF`

## Test plan

- New class `TestSarifAibomOutput` (5-8 tests). Pattern: build results
  directly or via `self_cls_detector().scan_data`, assert on structures,
  not prose.
- Full existing suite green; the ensemble re-key is the main regression
  risk (config `model_ensemble_weights` consumers: grep
  `model_ensemble_weights` across the repo before editing keys; there is
  a `to_dict` of config at `config.py` line ~225 that must stay coherent).
- Matrix: 7 versions. On 3.8 the f-strings and dict methods used must be
  compatible (no walrus in module scope is needed; avoid `dict |` merge
  syntax everywhere in new code).

## Done criteria

Machine-checkable. ALL must hold:

- [ ] `python3 main.py /tmp/smoke_mal.pkl -f sarif -o /tmp/out.sarif` exits 0 and `/tmp/out.sarif` is valid JSON with `"version": "2.1.0"`
- [ ] `python3 main.py /tmp/smoke_mal.pkl -f aibom -o /tmp/out.bom.json` exits 0 and the file contains `"bomFormat": "CycloneDX"`
- [ ] `grep -n "gradient_boosting" ensemble.py config.py` returns no matches
- [ ] `ls models/logistic_v2.json` exists; `python3 train_model.py --eval` (add a small eval mode that loads the artifact and prints holdout metrics) reports accuracy >= 0.97
- [ ] Full suite `OK` and matrix 7 x OK
- [ ] `/tmp/venv38/bin/python -m py_compile` on all created/edited files exits 0
- [ ] `grep -rn "perpl""exity" . --exclude-dir=.git -i` (pattern is split so this file stays clean; the shell concatenates it) returns nothing; no em dashes in new files
- [ ] No files outside the in-scope list modified
- [ ] `plans/README.md` status row updated

## STOP conditions

Stop and report back if:

- Any existing test verdict flips after the ensemble re-key and a small
  weight adjustment (within config defaults) does not restore it.
- `train_model.py` cannot reach 0.97 accuracy on generated families; the
  feature vector may be insufficient, which is a design problem to
  report, not to paper over by lowering the threshold.
- The fixture-generation import of the test modules fails (their layout
  changed); do not parse test files with regex, report instead.
- SARIF produced here fails GitHub ingestion in plan 003's dry run; stop
  and report the exact validation error rather than guessing schema fixes.

## Maintenance notes

- `models/logistic_v2.json` is a build artifact of `train_model.py`;
  whenever a fixture family is added to the tests, retrain (the trainer is
  deterministic, seed 20261218).
- The ensemble weights are the tuning surface; keep `rule_engine` as the
  dominant member so verdict semantics stay anchored to the audited rule
  logic.
- Reviewers should scrutinize: rule_for() mapping (a mis-mapped rule id
  makes GitHub display the wrong title), and that the logistic member
  cannot vote when its artifact is absent.
- Deferred: per-rule SARIF help URIs and GitHub's `helpUri` enrichment;
  versioned AIBOM serial numbers; both are cosmetic follow-ups.
