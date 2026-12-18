# Plan 001: Close the scanner-crash (EDP) bypass class and add a differential fuzz harness

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report; do not improvise. When done, update the status row for this plan
> in `plans/README.md`.
>
> **Drift check (run first)**: this repository intentionally keeps all work
> uncommitted. HEAD is `ad0d5a8` and must stay there. Instead of a git diff,
> confirm the "Current state" excerpts below still match the live code with:
> `sed -n '263,276p' detector.py` and `sed -n '487,489p' extractor.py`
> If the excerpts do not match, treat that as a STOP condition.

## Status

- **Priority**: P1
- **Effort**: M
- **Risk**: MED (changes the default verdict path; must not break the 188-test suite)
- **Depends on**: none
- **Category**: security
- **Planned at**: commit `ad0d5a8` (working tree equals the state pushed as `7a89d97` on the private v2.1 repo), 2026-12-18

## Why this matters

The USENIX Sec '26 paper "The Art of Hide and Seek" formalized
Exception-Directed Programming (EDP): craft a model file that triggers an
exception inside the scanner's parsing path; the scanner aborts early or
crashes, and the payload is never reported. The paper found 9 such
scanner-side loading-path exceptions in PickleScan, ModelScan and the
ZipFile library (double end-of-central-directory, bad centdir, diskno != 0,
oversized ZipInfo.extra, extract_version >= 6.4, STACK_GLOBAL argument
retrieval faults, eval MAGIC_NUMBER, unknown opcodes), each a real-world
detection bypass (https://www.usenix.org/system/files/usenixsecurity26-liu-tong.pdf,
Table 2).

This scanner has a literal instance of the EDP fail-open pattern: the
outermost exception handler of the core scan function returns a benign
verdict. Any crafted input that trips an unexpected exception anywhere in
the pipeline (feature extraction, ensemble, YARA enrichment) currently
produces `is_malicious=False`. Closing it plus a standing differential fuzz
harness turns the EDP class from a per-paper scramble into a continuously
tested invariant.

## Current state

Repository: `/home/user/workspace/repos/LordofTheBrines` (flat module
layout, all Python files at repo root). All work stays in the working
tree; never commit, never push (the user does pushes explicitly through a
separate private repo flow). Write NO em dashes (U+2014) in any file you
create or edit; use commas or semicolons. The tool-attribution string must
never appear in any file.

- `detector.py`: core scanner. `scan_data` (line 40) routes bytes through
  per-format triage modules, then extracts features and calls the ensemble.
  Its outermost handler (lines ~263-276) is the fail-open defect:

```python
        except Exception as e:
            logger.error(f"Error scanning pickle data: {e}")
            return DetectionResult(
                file=file_name,
                is_malicious=False,  # Default to benign on error
                confidence=0.0,
                threat_type="Error",
                explanation=f"An error occurred during scanning: {e}",
                feature_importances={},
                features={}
            )
```

- `extractor.py`: feature extraction. `_extract_opcode_features`
  (line ~398) parses with a prefix-tolerant disassembler and has an EOP
  fail-closed design, but its own broad handler (lines 487-488) discards
  the failure and falls through with no parse-error marker:

```python
        except Exception as e:
            logger.debug(f"Error extracting opcode features: {e}")
```

  After that handler, second-chance logic (protocol-magic rescan at lines
  ~494-523, then a raw GLOBAL scan fallback at lines ~525-537, then a
  ZIP-container fallback at line 543) runs. Module-level helper
  `_raw_dangerous_global_scan(data)` (line ~198) counts raw
  `c<dangerous-module>\n` GLOBAL text forms and is what the fallback uses.

- ZIP handling is spread over `extractor.py` (lines 543+ and 694+) and
  `pyinstaller_triage.py`, all on the stdlib `zipfile` surface the EDP
  paper attacks (its EDP-4 through EDP-9).

- Test conventions: `test_late2026_campaigns.py` holds the audit classes;
  `TestOpcodeLayerAudit` (line ~1607) builds byte-exact pickle fixtures
  with helpers such as `_p2_global_call(module, name)` and asserts on
  `result.is_malicious` / `result.confidence`. Model new tests on that
  class. The suite currently has 188 tests, all green.

## Commands you will need

| Purpose | Command | Expected on success |
|---|---|---|
| Full suite | `cd /home/user/workspace/repos/LordoftheBrines && python3 -m unittest discover -p "test_*.py"` | `OK` (188 tests, then more as you add them) |
| One class | `python3 -m unittest test_late2026_campaigns.TestEDPBypassAudit -v` | all new tests pass |
| 3.8 syntax gate | `/tmp/venv38/bin/python -m py_compile detector.py extractor.py fuzz_harness.py` | exit 0 |
| Full matrix | `for py in /tmp/venv38/bin/python /tmp/venv3.9/bin/python /tmp/venv3.10/bin/python /tmp/venv311/bin/python /tmp/venv3.12/bin/python /tmp/venv3.13/bin/python /usr/local/bin/python3.14; do $py -m unittest discover -p "test_*.py" 2>&1 | tail -1; done` | 7 x OK |
| CLI smoke | `python3 main.py /tmp/smoke_benign.pkl` | `found 0 malicious` |

## Scope

**In scope** (the only files you should modify or create):
- `detector.py` (outer exception handler only)
- `extractor.py` (the broad handler at line 487 only)
- `fuzz_harness.py` (create)
- `test_late2026_campaigns.py` (append a new test class)
- `plans/README.md` (status row)

**Out of scope** (do NOT touch):
- Any triage module (`npy_triage.py`, `gguf_triage.py`, ...); their
  per-router `except ... skipped` handlers are by-design routing fallbacks,
  not verdict paths.
- `ensemble.py`, `ml_detector.py`, `bayesian.py`.
- The EOP blocks in `detector.py` lines 184-228; they are correct.
- Any README change (a later plan owns README updates).

## Git workflow

This repo has a standing rule: NEVER commit, NEVER push. HEAD stays
`ad0d5a8`. Leave all changes as uncommitted working-tree modifications.
Do not create branches.

## Steps

### Step 1: Make the core scan failure fail-closed

In `detector.py`, replace the outermost `except Exception` block (lines
~263-276, excerpt above) with a fail-closed review result:

```python
        except Exception as e:
            logger.error(f"Error scanning pickle data: {e}")
            # EDP fail-closed (Hide-and-Seek, USENIX Sec '26): a crafted
            # input that trips an internal exception must never receive a
            # clean benign verdict; the scanner aborting early is exactly
            # the Exception-Directed-Programming bypass class. Fail closed
            # to review confidence.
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
```

Rationale for `is_malicious=False, confidence=0.50`: this mirrors the
existing review-cap semantics used elsewhere in this file (search for
`min(confidence, 0.50)` at the unknown-module and encrypted-zip caps).
Keep the exception type in the message for debugging.

**Verify**: `python3 - <<'EOF'
from detector import LordofTheBrines
from config import Config
class Boom:
    pass
det = LordofTheBrines(Config())
# force an internal exception via a broken feature extractor
det.feature_extractor.extract_features = lambda d: (_ for _ in ()).throw(ValueError("boom"))
r = det.scan_data(b"\x80\x04\x8c\x07doctest\x94\x8c\x0cdebug_script\x94\x93\x8c\x02id\x94\x85R.", "x.pkl")
print(r.threat_type, r.confidence, r.is_malicious)
assert r.confidence == 0.50 and not r.is_malicious and r.threat_type == "Analysis Error"
print("STEP 1 OK")
EOF`
→ prints `Analysis Error 0.5 False` then `STEP 1 OK`.

### Step 2: Mark extractor-internal faults as parse errors

In `extractor.py`, the handler at lines 487-488 discards internal
failures. Change it so an unexpected exception inside opcode extraction
still sets the EOP markers (the detector at `detector.py` lines 184-203
already escalates or review-caps on those markers):

```python
        except Exception as e:
            logger.debug(f"Error extracting opcode features: {e}")
            # EDP fail-closed: an unexpected internal failure must not
            # fall through as an unmarked (benign) file. Set the same
            # markers a mid-stream parse fault would set so the detector
            # review-caps or escalates.
            features["pickle_parse_error"] = True
            features["pickle_prefix_dangerous_globals"] = _raw_dangerous_global_scan(data)
```

Note: this handler is INSIDE `_extract_opcode_features`; the second-chance
magic-rescan and the ZIP fallback that follow may still legitimately
populate opcode features afterwards, and if the ZIP fallback returns
features with real opcode data, `pickle_parse_error` set here will only
review-cap non-malicious files (the existing detector block never lowers a
malicious verdict). That is the intended direction.

**Verify**: `python3 -m unittest discover -p "test_*.py" 2>&1 | tail -1` → `OK`, 188 tests (Step 1+2 must not break any existing green test; watch the EOP tests in TestOpcodeLayerAudit and the corrupted-pickle tests in test_late2026_campaigns.py most closely).

### Step 3: EDP regression fixtures

Append a new class to `test_late2026_campaigns.py`:

```python
class TestEDPBypassAudit(unittest.TestCase):
    """EDP (Exception-Directed Programming) regression corpus.

    Each fixture pairs a scanner-hostile structural corruption (the
    Hide-and-Seek Table-2 trigger classes) with a real dangerous GLOBAL
    payload. The invariant under test: no corruption may cause the
    scanner to return a confident benign verdict (confidence below the
    0.5 review floor) or to leak an unhandled exception.
    """
```

Build fixtures with the same hand-built-bytes style as
`TestOpcodeLayerAudit` (copy its `_p2_global_call` and `_p4_global_call`
staticmethods or import the class and reuse them). Required fixtures:

1. `test_edp_double_eocd_zip_payload_never_confident_benign`: a ZIP
   containing `data.pkl` (an `os.system` p2 payload) followed by a second
   `PK\x05\x06` end-of-central-directory block (EDP-4 shape).
2. `test_edp_bad_centdir_zip_payload_never_confident_benign`: same
   payload, corrupt the end-of-central-directory "number of central dir
   records" field to an impossible value (EDP-6 shape).
3. `test_edp_diskno_nonzero_zip_payload_never_confident_benign`: set the
   "number of this disk" field of the EOCD to 1 (EDP-7 shape).
4. `test_edp_oversized_extra_field_payload_never_confident_benign`: a
   ZIP whose `data.pkl` entry carries a multi-kilobyte `extra` field
   (EDP-8 shape).
5. `test_edp_stack_global_missing_args_never_confident_benign`: a p4
   stream where STACK_GLOBAL runs with fewer than two string pushes before
   it (pickletools faults mid-stream), prefixed by a GLOBAL
   `doctest.debug_script` call so the executed prefix is dangerous.
6. `test_edp_unknown_opcode_never_confident_benign`: a p2 stream with an
   undefined opcode byte (e.g. `\x00`) spliced after a dangerous prefix.
7. `test_edp_trailing_garbage_after_stop_stays_clean`: a valid benign
   dict pickle followed by 200 random bytes (this shape is legal; assert
   it stays benign, guarding against over-tightening).

For fixtures 1-4, construct the ZIP bytes by building a valid ZIP with
`zipfile.ZipFile(io.BytesIO())`, then surgically corrupting the EOCD bytes
(search for the last `PK\x05\x06` signature and patch fields at the
documented EOCD offsets; disk number at offset 4, total records at offset
10, extra fields via `zipfile.ZipInfo.extra`). Each malicious fixture
asserts:

```python
        result = self_cls_detector().scan_data(data, name)
        self.assertFalse(result.confidence < 0.50 and not result.is_malicious)
```

i.e. the verdict is either malicious or at/above the review floor. Also
assert `result.threat_type != "Error"` is NOT required (an Analysis Error
result is acceptable, it is review-tier by Step 1).

Version reality check: modern `zipfile` may tolerate some of these
corruptions and parse the inner pickle anyway. That is also a pass if the
payload is detected. The STOP-worthy outcome is ONLY: confident benign on
a payload-bearing corrupted file, or an unhandled exception escaping
`scan_data`.

**Verify**: `python3 -m unittest test_late2026_campaigns.TestEDPBypassAudit -v` → 7 tests, all pass. Then full suite → `OK`, 195 tests.

### Step 4: Differential fuzz harness

Create `fuzz_harness.py` at repo root (flat layout convention, docstring
style matching `safetensors_triage.py`: module docstring with references,
`logger = logging.getLogger("lordofthebrines.fuzz_harness")`).

Design:

- Seed templates: (a) dangerous p2/p4 payloads using the same byte shapes
  as `TestOpcodeLayerAudit` fixtures (posix.system, doctest.debug_script,
  uuid._get_command_stdout), (b) benign shapes (protocol-2 dict, a
  numpy-scalar-like `_codecs.encode` chain), (c) the EOP fixture shapes
  already in the test suite.
- Mutation schedule (seeded `random.Random(seed)`): byte flips limited to
  the opcode region (never before the protocol magic), opcode splices from
  a table of raw opcode bytes, truncations at random offsets, segment
  duplication, wrapping in a ZIP member `data.pkl` with occasional EOCD
  corruption (reuse the Step-3 corruption helpers by importing the test
  module is NOT allowed; duplicate the small helpers in the harness).
- Oracles, evaluated for every mutant through `LordofTheBrines(Config()).scan_data`:
  1. CRASH oracle: `scan_data` never raises (any exception = FAIL, record
     seed).
  2. FAIL-CLOSED oracle: if the mutant still contains a raw dangerous
     GLOBAL text form (`_raw_dangerous_global_scan(data) > 0`, import the
     helper from `extractor`) OR `pickle_parse_error` ends up set in
     `result.features`, then the result must not be
     `not is_malicious and confidence < 0.50`.
- CLI: `python3 fuzz_harness.py --rounds 2000 --seed 1337 [--out fuzz_failures.txt]`.
  Default rounds 2000. Deterministic per seed. On failure: print the seed,
  the failing oracle, and write a hex dump of the mutant to the out file,
  exit 1. On success print `FUZZ OK: N mutants, 0 failures` and exit 0.
- Runtime budget: 2000 mutants must complete in under 120 seconds on this
  machine (avoid enormous mutants; cap size at 64 KiB per mutant).

**Verify**: `python3 fuzz_harness.py --rounds 500 --seed 42` → exit 0, `FUZZ OK: 500 mutants, 0 failures`. Then run `python3 fuzz_harness.py --rounds 500 --seed 7` to exercise a second seed.

### Step 5: Wire a fast smoke test of the harness into the suite

Append one test to `TestEDPBypassAudit`:

```python
    def test_fuzz_smoke_invariants_hold(self):
        import fuzz_harness
        failures = fuzz_harness.run_rounds(rounds=300, seed=20261218)
        self.assertEqual(failures, [], f"fuzz invariant violations: {failures[:3]}")
```

To make this possible, structure `fuzz_harness.py` with a reusable
`run_rounds(rounds, seed) -> list` returning the failure list, and a
`main()` for the CLI. Keep 300 rounds so the full suite stays under ~30
seconds total.

**Verify**: full suite `python3 -m unittest discover -p "test_*.py"` → `OK`, 196 tests, under ~40 seconds.

## Test plan

- New class `TestEDPBypassAudit` with the 7 EDP fixtures plus the fuzz
  smoke test (8 tests total). Structural pattern: `TestOpcodeLayerAudit`
  in `test_late2026_campaigns.py`.
- Existing 188 tests must remain green, especially:
  `TestOpcodeLayerAudit` (gadget/benign tiers) and the EOP/corrupted
  pickle tests; Steps 1-2 change failure paths and are the regression
  risk.
- Matrix: all 7 Python versions green.

## Done criteria

Machine-checkable. ALL must hold:

- [ ] `python3 -m unittest discover -p "test_*.py"` → `OK`, 196 tests
- [ ] `grep -n "Default to benign on error" detector.py` returns no match
- [ ] `grep -n "Internal analysis error" detector.py` returns 1 match
- [ ] `grep -n "pickle_parse_error" extractor.py` returns at least 3 matches (existing 2 + the new 1)
- [ ] `python3 fuzz_harness.py --rounds 500 --seed 42` exits 0
- [ ] Full 7-version matrix prints OK seven times
- [ ] `/tmp/venv38/bin/python -m py_compile detector.py extractor.py fuzz_harness.py test_late2026_campaigns.py` exits 0
- [ ] `grep -rlP "\x{2014}" . --exclude-dir=.git` finds no new files (no em dashes)
- [ ] No files outside the in-scope list are modified
- [ ] `plans/README.md` status row updated to DONE

## STOP conditions

Stop and report back (do not improvise) if:

- The excerpt at `detector.py` lines 263-276 or `extractor.py` lines
  487-488 does not match (code drifted since this plan was written).
- Any of the 7 EDP fixtures produces a confident benign verdict
  (confidence < 0.5, not malicious) on a payload-bearing corruption that
  you cannot fix within the in-scope files; that means the bypass lives
  in a router or triage module and needs its own plan.
- Fixing the fail-open default breaks more than 2 existing green tests in
  a way not obviously related to error-path verdicts.
- The fuzz harness cannot complete 2000 rounds in ~2 minutes even after
  capping mutant size; report the actual throughput instead of silently
  shrinking coverage.

## Maintenance notes

- The two fail-closed changes shift some formerly "clean error" files to
  review tier; if users of the CLI report noise on corrupt-but-benign
  files, the tuning knob is the 0.50 confidence, not reverting the
  verdict direction.
- The EDP fixture list must grow whenever a new paper documents a new
  ZipFile or pickletools loading-path exception; the fuzz harness is the
  discovery mechanism, the fixture class is the lock-in.
- A reviewer should scrutinize: (1) that Step 2's marker-setting cannot
  fire for plain non-pickle files (it only runs inside the opcode-feature
  path), and (2) that the fuzz CRASH oracle has no silent except that
  would mask a real scan_data failure.
- Deliberately deferred: true differential testing against a real
  `pickle.loads` in a subprocess sandbox (the harness only self-diffs the
  scanner against its own invariants). That needs an isolation design and
  is a follow-up plan.
