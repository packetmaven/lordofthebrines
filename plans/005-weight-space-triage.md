# Plan 005: Add weight-space triage (undisclosed-modification and payload-vocabulary profiling)

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to
> the next step. If anything in the "STOP conditions" section occurs, stop
> and report; do not improvise. When done, update the status row for this
> plan in `plans/README.md`.
>
> **Drift check (run first)**: HEAD is `ad0d5a8` and intentionally stays
> there. Confirm the excerpts still match: `grep -n "def
> parse_safetensors" safetensors_triage.py` and `grep -n "def route_bytes"
> gguf_triage.py`. Read the current `parse_safetensors` and the GGUF
> parser's public surface before writing Step 1. On mismatch or missing
> surface, STOP.

## Status

- **Priority**: P3 (strategic flagship; run last)
- **Effort**: L
- **Risk**: MED (new review-tier surface with real FP potential for coding models; the FP guards are load-bearing)
- **Depends on**: none (soft: numpy, already required by the test suite)
- **Category**: direction (detection coverage)
- **Planned at**: commit `ad0d5a8` (working tree equals the state pushed as `7a89d97` on the private v2.1 repo), 2026-12-18

## Why this matters

Every artifact scanner on the market stops at serialization payloads and
graph structure; none of the open-source ones look at the weights. The
CrowdStrike November 2026 research
(https://www.crowdstrike.com/en-us/blog/supply-chain-risk-from-backdoored-lora-models/)
demonstrated a two-stage static pipeline that caught 8/8 backdoored lab
models with zero false positives on benign controls: subtract the base
model, profile the per-layer difference (undisclosed merged LoRAs,
noise-padded backdoors), and read the tokenizer vocabulary for
payload-shaped tokens, then confirm with targeted trigger recovery.
Neural Sentinel (https://arxiv.org/pdf/2611.28543) showed the same works
reference-optionally across 14 architecture families. This plan builds
the static stage: a weight-space triage that flags undisclosed weight
modifications and payload-shaped vocabulary for human review. It is
deliberately review-tier, never auto-malicious, because weight statistics
alone cannot prove intent; that honesty is what separates it from
scanner-vaporware.

## Current state

Repository: `/home/user/workspace/repos/LordofTheBrines` (flat layout).
Standing rules: never commit, never push, HEAD stays `ad0d5a8`; no em
dashes (U+2014); the tool-attribution string must never appear in any file.
Optional dependencies degrade gracefully; the test matrix has numpy
everywhere but NOT torch.

- `safetensors_triage.py`: owns safetensors strictness. Its parser:

```python
def parse_safetensors(data: bytes) -> Optional[Dict]:
    """
    Parse a safetensors file: 8-byte little-endian header length,
    a JSON header, then the tensor data region. Returns
    {"header": ..., "tensors": {name: (begin, end)}, "data_region": n}
    or None when the bytes are not a parseable safetensors file.
    """
```

- `gguf_triage.py`: parses GGUF headers (v2/v3), computes declared tensor
  block sizes and the declared end of tensor data. Read it fully before
  starting: this plan needs a tensor-name/dtype/offset listing; if its
  parser does not expose one, extend it IN THIS PLAN (it is in scope).
- `npy_triage.py`: `.npy`/`.npz` triage including the XOR sweep; its
  header parsing already yields dtype and payload extent.
- Routing convention (same as plan 004): a module-level
  `route_bytes(data, file_name, config) -> Optional[DetectionResult]`,
  wired into `detector.py:scan_data` with an `enable_*_triage` config
  flag (exemplars: `detector.py` lines ~92-100, `config.py` line ~76).
- Verdict semantics conventions already in the codebase: review-tier
  results are `is_malicious=False, confidence=0.50` with an explicit
  "review manually" note (see the unknown-module cap and encrypted-zip
  cap in `detector.py`). Weight triage must follow exactly this shape.
- Tokenizer files currently flow through `template_triage.py` (for
  `tokenizer_config.json` / `chat_template.jinja`) and the generic path;
  a `vocab.json`/`tokenizer.json`/`merges.txt` arrives nowhere today
  except raw pickle/byte heuristics. Check with
  `grep -rn "tokenizer.json\|vocab" *.py | grep -v test_ | head`.

## Commands you will need

| Purpose | Command | Expected on success |
|---|---|---|
| Full suite | `cd /home/user/workspace/repos/LordoftheBrines && python3 -m unittest discover -p "test_*.py"` | `OK` |
| New class | `python3 -m unittest test_late2026_campaigns.TestWeightSpaceTriage -v` | all pass |
| 3.8 gate | `/tmp/venv38/bin/python -m py_compile weights_triage.py gguf_triage.py detector.py config.py test_late2026_campaigns.py` | exit 0 |
| Matrix | the 7-venv loop from plan 001 | 7 x OK |
| Banner/no-em-dash | the README check snippet from plan 002 Step 8 | `README OK` |

## Scope

**In scope**:
- `weights_triage.py` (create)
- `gguf_triage.py` (extend the parser to expose a tensor listing ONLY if needed; no verdict changes there)
- `detector.py` (one routing block + routing call for tokenizer vocabulary files)
- `config.py` (one enable flag + to_dict entry)
- `test_late2026_campaigns.py` (append `TestWeightSpaceTriage`)
- `README.md` (one new subsection under detection capabilities; test counts updated exactly)
- `plans/README.md` (status row)

**Out of scope**:
- Any verdict that marks a file malicious from weight statistics alone.
- Trigger recovery / behavioral probing (CrowdStrike stage 2; needs
  running the model, excluded from a static scanner by design).
- torch-dependent formats: pickle-serialized `.bin`/`.pt` tensor data
  (needs torch to read safely; v1 covers safetensors and GGUF only).
- `.npy` weight profiling (npy files are single arrays; the existing npy
  triage already owns them).
- SpillScan-style embedding analysis.

## Git workflow

Standing rule: NEVER commit, NEVER push; HEAD stays `ad0d5a8`.

## Steps

### Step 1: Tensor norm profiler (safetensors + GGUF)

Create `weights_triage.py` (style exemplar `safetensors_triage.py`):

```python
"""
Weight-space triage for LordofTheBrines.

Flags undisclosed weight modifications and payload-shaped tokenizer
vocabulary for human review, the static first stage of the
CrowdStrike LoRA-backdoor pipeline (Nov 2026) and the Neural Sentinel
forensic triage (arXiv 2611.28543). Weight statistics alone never mark
a file malicious: every finding lands in the review tier with explicit
evidence, because a z-score cannot prove intent.

numpy-only; no torch dependency. safetensors and GGUF formats in v1.

Static, execution-free analysis only.

References:
    https://www.crowdstrike.com/en-us/blog/supply-chain-risk-from-backdoored-lora-models/
    https://arxiv.org/pdf/2611.28543
"""
```

Core function:

```python
def profile_tensor_norms(data: bytes, file_name: str) -> Optional[Dict]:
    """
    Returns {"tensors": [(name, dtype, byte_len, l2_norm, mean_abs), ...],
             "file": file_name} or None when the format is not supported.
    """
```

Implementation:
- safetensors: reuse `parse_safetensors` from `safetensors_triage`. For
  each tensor window (begin, end), interpret per the header dtype string
  (support at minimum `F32`, `F16`, `BF16`, `I64`, `I32`, `I8`, `U8`;
  skip with a note for anything else). numpy conversion: build the dtype
  map explicitly (`np.dtype("<f4")` etc.); for BF16 (no native numpy
  dtype on older versions) read as uint16 and convert
  `((u16.astype(np.uint32) >> 16).view? ...`: implement the standard
  bf16→f32 widening:
  `(u16.astype(np.uint32) << 16).view(np.float32)` for little-endian).
  Compute `l2_norm = float(np.sqrt((x.astype(np.float64)**2).sum()))`
  and `mean_abs`.
- GGUF: use/extend the `gguf_triage` parser to list tensors with
  (name, gguf dtype, offset, byte length). GGUF dtypes: map the common
  float types (0/F32, 1/F16, and the quantized families 8/9/10/11/12/13
  for Q4_0/Q4_1/Q5_0/Q5_1/Q8_0/Q8_1 style blocks) to byte lengths via
  the block sizes `gguf_triage` already knows. For norm computation on
  quantized tensors, read the raw block bytes and compute a
  BYTE-domain l2 norm (norms-of-bytes are comparable within one file;
  do NOT pretend to dequantize). Document this limitation in the
  docstring.

### Step 2: Undisclosed-modification profile analysis

```python
def analyze_profiles(profile: Dict, config) -> Optional[DetectionResult]:
```

Rules (all review-tier; thresholds in module constants):
1. OUTLIER TENSORS: compute the file-internal z-score of each tensor's
   l2_norm (after log-scaling: `z = (log1p(norm) - mean) / std` over the
   file's own tensors, minimum 8 tensors; fewer → rule skipped). Tensors
   with `abs(z) > 4.0` (constant `NORM_ZSCORE_THRESHOLD = 4.0`) are
   outliers. 1-2 outliers → review 0.5 with the tensor names listed
   (max 5 named); >= 3 → review 0.6.
2. ZERO-WEIGHT CAMOUFLAGE: tensors with byte_len >= 64 and l2_norm == 0
   while the file's median norm > 0 (all-zero "weights" hiding padding
   or an appended payload the format check missed): review 0.5.
3. DOMINANT SINGLE TENSOR: one tensor holding > 90% of all tensor bytes
   AND its norm profile differing from the rest by > 4 sigma: review
   0.5 (the "noise-padded shell backdoor" shape CrowdStrike describes).
Aggregate: findings joined with "; " into the explanation, verdict
`is_malicious=False`, `confidence = max(0.5, computed)`, capped at 0.6,
`threat_type="Review"`. NO findings → explicit benign
`confidence=0.9, threat_type="Benign"` with explanation "weight profile
consistent" (the module owns safetensors/GGUF files only if the
respective strictness triages already returned None; see Step 3 routing
order).

FP GUARD (critical): log-scaling and file-internal z-scores exist so
that legitimately weird-but-uniform architectures (embedding tables
with huge norms, single-layer heads) do not flag; the z-score compares
a tensor to ITS OWN FILE, never across files.

### Step 3: Base-model diff mode (CLI flag)

Add `--diff-base PATH` to `main.py` (near the other scan flags) and
implement in `weights_triage.py`:

```python
def diff_against_base(target_data: bytes, target_name: str, base_data: bytes, base_name: str) -> Optional[DetectionResult]:
```

- Parse both files with `profile_tensor_norms` (safetensors only in v1;
  GGUF-vs-GGUF optional if parser symmetry is trivial).
- Match tensors by name. For each matching pair, compute the elementwise
  difference array (numpy, dtype from header; skip dtype-mismatched
  pairs with a note). Profile the difference: `diff_l2`, and the
  fraction of changed elements (nonzero after tolerance 1e-6 relative).
- Verdicts:
  - > 80% of tensors byte-identical and changed tensors showing
    low-rank structure (diff matrix rank via `numpy.linalg.matrix_rank`
    << min(dim) for 2-D tensors, threshold ratio < 0.1): "disclosed
    LoRA-style merge detected" → benign note 0.9 (this is what a
    legitimate merged LoRA looks like; the model card should say so,
    but it is not suspicious by itself).
  - Sparse few-tensor modifications (<= 10% of tensors changed, others
    identical): review 0.5 "undisclosed sparse weight modification;
    base-model diff shows isolated altered tensors".
  - Broad changes: benign note "diffuse fine-tune pattern" 0.9.
  - Name-set mismatch (tensors in one but not the other): review 0.5
    with the count.
- The diff mode is directory-level UX: in `main.py`, when `--diff-base`
  is set, require a single target file path; on any parse failure on
  either side, fail closed to review 0.5.

### Step 4: Payload-shaped vocabulary scan

Tokenizer vocabulary check as a second entry point in
`weights_triage.py`:

```python
def scan_vocabulary(data: bytes, file_name: str, config) -> Optional[DetectionResult]:
```

- Routing (wired in `detector.py` before generic paths): file names
  `vocab.json`, `tokenizer.json`, `merges.txt`, `spiece.model` is NOT
  parsed (binary protobuf, skip, return None); JSON vocabularies only.
- Walk `vocab.json` (`{token: id}`) and `tokenizer.json` (the
  `model.vocab` object under the added-tokens and vocab sections).
- PAYLOAD SHAPES (review 0.5, never malicious alone; the tokenizer of a
  coding model legitimately contains shell words):
  1. token containing a URL with an http(s) scheme
  2. token matching `^[A-Za-z0-9+/]{40,}={0,2}$` (base64 blob token)
  3. token containing `curl`, `wget`, `irm`, `iex`, `/bin/sh`,
     `powershell` AND a separate token containing an http URL in the same
     vocabulary (the combo is the signal; each alone is not)
  4. an added-token whose decoded form contains `tool_call` + URL
     adjacency (the CrowdStrike tool-call canary shape).
- Verdicts: shape 1 alone → review 0.5 with the token quoted (max 3
  examples); shape 3/4 combos → review 0.6; clean vocabulary → None
  (fall through; vocabulary files are not otherwise the scanner's to own,
  do NOT emit confident benign for a file whose only property is being a
  vocab).

### Step 5: Wiring

`detector.py`:
- After the safetensors block (lines ~63-71) and BEFORE returning any
  benign safetensors verdict, route: read that block first; the weight
  profile must run on files the strictness triage did NOT flag, so the
  weight block goes AFTER `safetensors_triage.route_bytes` returns None
  but the natural insertion is a new block right after it, re-checking
  the extension/parse. Simplest correct shape (following the existing
  convention):

```python
            # Weight-space triage: undisclosed modifications and payload
            # vocabulary (CrowdStrike LoRA stage 1, Neural Sentinel).
            try:
                import weights_triage
                if getattr(self.config, "enable_weights_triage", True):
                    routed = weights_triage.route_bytes(data, file_name, self.config)
                    if routed is not None:
                        return routed
            except Exception as wt_e:
                logger.debug(f"Weights triage skipped: {wt_e}")
```

  where `weights_triage.route_bytes` internally: (a) vocabulary check for
  vocab/tokenizer JSON names, (b) safetensors: parse; if
  `safetensors_triage` would have flagged it (strictness findings),
  return None (that module runs first and owns those verdicts); else
  norm-profile analysis; (c) GGUF: same split against `gguf_triage`
  findings; (d) otherwise None. IMPORTANT: read the current
  safetensors/gguf blocks in `detector.py` (lines ~49-77) to confirm
  ordering; the new block must come AFTER both.
- `config.py`: `self.enable_weights_triage = True` + to_dict entry.
- `main.py`: `--diff-base PATH` flag (Step 3 UX).

**Verify**: `python3 - <<'EOF'
from weights_triage import route_bytes
assert route_bytes(b"{}", "a.txt", None) is None
print("WIRING OK")
EOF`
plus full suite `OK` (the safetensors/GGUF strictness tests are the regression risk: the new module must not shadow their verdicts; if any flipped, your ordering is wrong).

### Step 6: Fixtures and tests

Append `TestWeightSpaceTriage` to `test_late2026_campaigns.py`.
Fixture builders (numpy + `zipfile`/struct only):

- `_build_safetensors(tensors: dict) -> bytes`: hand-serialize a
  safetensors buffer (8-byte LE header length, JSON header with
  `__metadata__` optional and per-tensor `dtype`/`data_offsets`/`shape`,
  then concatenated little-endian data). ~20 lines; do not import
  safetensors-the-package.
- `_build_gguf_with_tensors(...)`: reuse the GGUF fixture builder ALREADY
  in `test_late2026_campaigns.py` (search for `b"GGUF"` in the GGUF test
  class; extend it rather than duplicating).

Tests:
1. `test_outlier_tensor_profiles_to_review`: 12 uniform-norm F32 tensors
   + one with 1000x the norm → review 0.5, outlier named in explanation,
   not malicious.
2. `test_uniform_tensors_stay_benign`: 12 similar tensors → benign.
3. `test_too_few_tensors_skips_zscore`: 4 uniform tensors + 1 wild one
   → benign (rule needs >= 8; documents the guard).
4. `test_all_zero_tensor_review`: one all-zero 128-byte tensor among
   normal ones → review.
5. `test_gguf_norm_profile_runs`: GGUF fixture with F32 tensors →
   either benign or review with a parse note; assert no exception and
   verdict consistency (review-or-benign, never malicious).
6. `test_vocabulary_payload_combo_review`: vocab.json with tokens
   [`"powershell"`, `"https://evil.example/x"`] → review 0.6.
7. `test_vocabulary_coder_fp_guard`: vocab.json with tokens
   [`"/bin/sh"`, `"compile"`, `"g++"`] but NO URL token → fall-through
   (route_bytes returns None) or benign; NOT flagged.
8. `test_diff_base_sparse_change_review`: two safetensors buffers,
   identical except one tensor changed → review "undisclosed sparse".
9. `test_diff_base_identical_benign`: identical buffers → benign note.
10. `test_diff_base_lowlrank_benign_lora`: a rank-1 update
    (`np.outer(u, v)`) on one tensor → benign "LoRA-style" note.

**Verify**: `python3 -m unittest test_late2026_campaigns.TestWeightSpaceTriage -v` → 10 tests pass; full suite `OK`; matrix 7 x `OK`.

### Step 7: README subsection

Add `### Weight-space triage (undisclosed modifications)` under the
model-format section (after the safetensors/GGUF subsections): describe
the three surfaces (norm-profile outliers, base-model diff with the
LoRA-benign carve-out, payload-shaped vocabulary), the review-tier-only
philosophy (weight statistics never prove intent), the CrowdStrike and
Neural Sentinel references, and the numpy-only/no-torch scope. Update
test counts exactly (recount as in plan 004 Step 7). Standing README
rules: no em dashes; banner byte-identical (check as in plan 002).

## Test plan

- `TestWeightSpaceTriage` (10 tests). Pattern: byte-built fixtures via
  struct/zipfile, assertions on verdict tier and explanation content.
- Existing safetensors/GGUF strictness tests must stay green (routing
  order regression is the main risk).
- Matrix green on all 7 versions (numpy-only code; BF16 widening must
  work on 3.8: verify no reliance on numpy features newer than 3.8-era
  numpy, the matrix run is the gate).

## Done criteria

Machine-checkable. ALL must hold:

- [ ] `python3 -m unittest discover -p "test_*.py"` → `OK` with the new class
- [ ] `python3 main.py <(fixture dir with outlier model.safetensors)>` prints a review-tier entry (verify with a temp dir built by the test's fixture builder run once manually)
- [ ] `grep -n "enable_weights_triage" config.py | wc -l` returns 2
- [ ] No code path in `weights_triage.py` returns `is_malicious=True` (`grep -n "is_malicious=True" weights_triage.py` returns nothing)
- [ ] Matrix 7 x OK; `/tmp/venv38/bin/python -m py_compile weights_triage.py` exit 0
- [ ] No em dashes, no tool-attribution string in any new/edited file
- [ ] No files outside the in-scope list modified; nothing committed/pushed
- [ ] `plans/README.md` status row updated

## STOP conditions

Stop and report back if:

- `gguf_triage.py`'s parser cannot be extended to a tensor listing
  without restructuring its verdict logic (report the exact function
  signatures you found; the plan deliberately allows extending it, but
  not rewriting its checks).
- The safetensors strictness tests or GGUF strictness tests flip verdicts
  after wiring (routing-order conflict you cannot resolve with block
  placement).
- The z-score rule flags the realistic benign fixtures you can build
  (uniform random tensors at different scales): if you cannot build ANY
  multi-scale benign fixture that passes, the thresholds are wrong and
  tuning them below 3-sigma without evidence is guessing; report.
- `numpy.linalg.matrix_rank` proves too slow on the fixture sizes (cap
  fixture tensor dims at 256x256; if still slow, report rather than
  shrink coverage silently).

## Maintenance notes

- Thresholds (`NORM_ZSCORE_THRESHOLD`, the 0.6 cap, the low-rank ratio)
  are calibration knobs; each adjustment must move a fixture with it.
- When torch support is added later for `.pt`/`.bin`, the diff mode
  extends naturally but MUST keep the same review-tier semantics.
- The vocabulary combo rules will need maintenance as coding models
  legitimately ship shell-word vocabularies; the URL-combo requirement
  is the FP firewall, keep it.
- Reviewers should scrutinize: that norm computation never reads beyond
  a tensor's declared window (bounds discipline), and that the diff mode
  never silently treats a failed base parse as "no diff".
- Deliberately deferred: behavioral trigger recovery (stage 2, needs
  running models), embedding-space analysis (SpillScan), GGUF-vs-base
  cross-format diffs.
