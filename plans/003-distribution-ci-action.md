# Plan 003: Ship the distribution surface: CI matrix, GitHub Action, pre-push hook, fail-on-detection, and Hugging Face remote scan

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to
> the next step. If anything in the "STOP conditions" section occurs, stop
> and report; do not improvise. When done, update the status row for this
> plan in `plans/README.md`.
>
> **Drift check (run first)**: HEAD is `ad0d5a8` and intentionally stays
> there. Confirm the excerpts still match: `sed -n '510,521p' main.py`
> (the `return 0` tail), and that `-f` includes `sarif` if plan 002
> landed (`grep -n "sarif" main.py`). On mismatch, STOP.

## Status

- **Priority**: P1
- **Effort**: M
- **Risk**: LOW (additive CLI flags and new files; the scan pipeline is untouched)
- **Depends on**: plans/002-sarif-aibom-real-ensemble.md (the Action uploads SARIF; only the CI-workflow and hook steps are independent of it)
- **Category**: dx | direction
- **Planned at**: commit `ad0d5a8` (working tree equals the state pushed as `7a89d97` on the private v2.1 repo), 2026-12-18

## Why this matters

A scanner nobody runs protects nobody. Today adoption requires cloning and
running a CLI by hand: the repo has no CI, no GitHub Action, no
pre-push/pre-commit hook, and the CLI always exits 0 even when it finds
malicious files, so no script can gate on it. The Malspark November 2026
poisoned-GGUF findings (five repositories, 2,428 downloads before anyone
noticed) and tools like gguf-radar demonstrate where this market is going:
artifact scanning lives in CI, in the promotion pipeline, not in ad-hoc
terminal sessions. The pickle-sentry project shows the second adoption
surface: remote scanning of a Hugging Face repository by name, without
requiring users to download anything first. This plan builds those
surfaces around the existing CLI with additive flags and new files.

## Current state

Repository: `/home/user/workspace/repos/LordoftheBrines` (flat layout).
Standing rules: never commit, never push, HEAD stays `ad0d5a8`; no em
dashes (U+2014); the tool-attribution string must never appear in any file.
The repo has no `.github/` directory, no CI, and no scripts/ directory.

- `main.py`: CLI entry. It accepts a single `path` argument (line 114,
  `nargs="?"`, default `"."`), scans that file or directory, prints or
  writes results, and ALWAYS returns 0 at the end of `main()`:

```python
                for path, result in malicious_files.items():
                    print(f"- {path} (Confidence: {result.confidence:.2f})")

    return 0
```

- Output formats come from `-f/--format`; if plan 002 landed it includes
  `text`, `json`, `html`, `sarif`, `aibom`.
- The suite runs with: `python3 -m unittest discover -p "test_*.py"` and
  must stay green (188+ tests). Tests import `numpy`; a few use `py7zr`
  if present; `yara-python` is optional (an emulator covers its rules).
- `git_history_scan.py` provides `scan_history(path, detector)` used by
  the `--git-history` flag; `shadow_module_scan.py` provides
  `check_directory`. The Action will reuse these flags as-is.
- Optional deps degrade gracefully everywhere (yara, rich, matplotlib,
  sklearn, fickling). Any new dependency must follow the same pattern.

## Commands you will need

| Purpose | Command | Expected on success |
|---|---|---|
| Full suite | `cd /home/user/workspace/repos/LordofTheBrines && python3 -m unittest discover -p "test_*.py"` | `OK` |
| CLI exit code check | `python3 main.py /tmp/smoke_mal.pkl --fail-on-detection; echo "rc=$?"` | `rc=1` |
| Hook dry run | `bash scripts/pre-push-hook.sh --dry-run /home/user/workspace/repos/LordoftheBrines` | summary line, exit 0 when clean |
| HF scan unit tests | `python3 -m unittest test_late2026_campaigns.TestHubScan -v` | all pass, no network used |
| Action schema sanity | `python3 -m json.tool action.yml > /dev/null 2>&1 \|\| python3 -c "import yaml,sys; yaml.safe_load(open('action.yml')); print('YAML OK')"` | YAML OK (yaml available in CI contexts; PyYAML may not be installed locally, that is fine) |

## Scope

**In scope**:
- `main.py` (add flags: `--fail-on-detection`, `--fail-on-review`,
  `--hf-repo`, `--max-total-mb`; exit-code logic)
- `hf_hub_scan.py` (create), `scripts/pre-push-hook.sh` (create),
- `.github/workflows/ci.yml` (create), `action.yml` (create),
  `requirements-dev.txt` (create)
- `test_late2026_campaigns.py` (append `TestHubScan` and exit-code tests)
- `README.md` (one new "CI and hooks" section)
- `plans/README.md` (status row)

**Out of scope**:
- Any scanner/detector/extractor/triage module.
- Publishing the Action to the GitHub marketplace (explicitly not done;
  the user decides distribution).
- Any push of the `.github/` or `action.yml` files to a remote (the
  standing rule: files are created locally only).

## Git workflow

Standing rule: NEVER commit, NEVER push; HEAD stays `ad0d5a8`. Note in
the README section that CI only takes effect once the user pushes these
files to a repo of their choosing.

## Steps

### Step 1: Exit-code flags

In `main.py` add two flags near the existing `--strict-torch` argument:

```python
    parser.add_argument(
        "--fail-on-detection",
        action="store_true",
        help="Exit with code 1 if any scanned file is flagged malicious (for CI gates).",
    )
    parser.add_argument(
        "--fail-on-review",
        action="store_true",
        help="Additionally exit with code 1 if any file lands in the review tier (confidence ~0.5).",
    )
```

At the end of `main()` replace `return 0` with:

```python
    if args.fail_on_detection and malicious_files:
        return 1
    if args.fail_on_review:
        review_tier = [
            p for p, r in results.items()
            if (not r.is_malicious) and 0.45 <= r.confidence <= 0.60
        ]
        if malicious_files or review_tier:
            return 1
    return 0
```

Keep `return 1` semantics for invalid paths (already present at lines 307
and 468 in some flows; do not alter those existing early returns).

**Verify**: `python3 main.py /tmp/smoke_mal.pkl --fail-on-detection; echo "rc=$?"` → `rc=1`; without the flag → `rc=0`; on a clean pickle → `rc=0` with the flag.

### Step 2: Hugging Face remote scan module

Create `hf_hub_scan.py` (flat layout, docstring style of
`safetensors_triage.py`, `logger = logging.getLogger("lordofthebrines.hf_hub_scan")`):

- Public API:
  - `list_repo_files(repo_id: str, token: Optional[str] = None, timeout: int = 20) -> List[dict]`
    GET `https://huggingface.co/api/models/{repo_id}/tree/main?recursive=true`
    using `urllib.request` (stdlib only; requests if importable for
    redirect handling, but stdlib must suffice). Parse the JSON array of
    `{path, size, type}` entries; return file entries with sizes.
  - `select_candidates(entries: List[dict], max_total_mb: int = 512) -> List[dict]`
    keeping files whose extension is in the scanner's model/pickle set
    (mirror the `SUPPORTED` extension list from `main.py` line ~24:
    `.pkl .pickle .npy .npz .py .gguf .safetensors .bin .vsix .tgz
    .tflite .tflm .onnx .exe .md .html .htm .joblib .pt .pth .ckpt .dill`
    plus `tokenizer_config.json`, `chat_template.jinja`,
    `tokenizer.chat_template` style GGUF metadata is handled by the
    scanner itself), honoring a cumulative size budget (skip and log when
    exceeded; never fail the scan for budget reasons).
  - `download_file(repo_id: str, path: str, token=None, timeout=60) -> bytes`
    GET `https://huggingface.co/{repo_id}/resolve/main/{path}`.
  - `scan_repo(repo_id: str, detector, config, token=None, max_total_mb=512) -> dict`
    orchestrating the above and returning `{path: DetectionResult}`;
    network errors are caught per-file and recorded as fail-closed
    review-tier `DetectionResult`s (confidence 0.50, threat_type
    "Download Error"), never omitted silently. Token from parameter,
    else `os.environ.get("HF_TOKEN")` or `HUGGINGFACE_TOKEN`.
- Never raises; a repo-level failure returns `{"<repo_id>": <review-tier result>}`.

**Verify**: `python3 - <<'EOF'
from hf_hub_scan import select_candidates
entries = [{"path": "model.pkl", "size": 100}, {"path": "README.md", "size": 10}, {"path": "weights/model.safetensors", "size": 10}]
c = select_candidates(entries, max_total_mb=512)
assert {e["path"] for e in c} == {"model.pkl", "weights/model.safetensors", "README.md"}
print("STEP 2 OK")
EOF`
(README.md is in the supported set on purpose: lure-document triage scans it.)

### Step 3: Wire `--hf-repo` into the CLI

In `main.py`: add `--hf-repo REPO_ID` (e.g. `org/model-name`) and
`--max-total-mb INT` (default 512). When `--hf-repo` is given, the
positional `path` must be absent (error out with exit code 1 and a clear
message if both are provided). The scan flow becomes:

```python
    if args.hf_repo:
        from hf_hub_scan import scan_repo
        results = scan_repo(args.hf_repo, detector, args.max_total_mb)
    elif os.path.isfile(args.path) or os.path.isdir(args.path):
        ...  # existing flow unchanged
```

All downstream handling (malicious summary, output formats, exit codes)
works on `results` unchanged. Note: the `detector` variable already
exists in `main()` (find `detector = LordofTheBrines(` to locate the
construction; keep it).

**Verify**: `python3 main.py --hf-repo __nonexistent__org__/__repo__ 2>/dev/null; echo "rc=$?"` → `rc=1` (invalid-path branch or download-error review result with --fail-on-review; without flags rc=0 but output must contain a review-tier entry). Use a unit test (Step 5) rather than real network for the green path.

### Step 4: Pre-push hook

Create `scripts/pre-push-hook.sh` (executable bit set: `chmod +x`):

```bash
#!/usr/bin/env bash
# LordofTheBrines pre-push hook: scans model-ish files changed in the
# commits being pushed and blocks the push when any is malicious.
# Install: cp scripts/pre-push-hook.sh .git/hooks/pre-push && chmod +x .git/hooks/pre-push
set -u
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLI_DIR="${LOTB_HOME:-$REPO_ROOT}"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1
```

Behavior:
- Read the `refs` lines from stdin (`while read local_ref local_sha remote_ref remote_sha`).
- For dry-run mode (no stdin refs), scan the repo working tree.
- Build the changed-file list with
  `git diff --name-only --diff-filter=ACMRT "$remote_sha..$local_sha"` when
  SHAs are available, else fall back to `git diff --name-only HEAD`.
- Filter to the model/pickle extension set; if empty, exit 0 with
  `pre-push: no model artifacts changed`.
- Run `python3 "$CLI_DIR/main.py" <files...> --fail-on-detection` (one
  invocation; note the CLI's path argument is a single path today, so
  invoke once per file with a counter, or scan the smallest common
  directory when all files share one; prefer per-file for precision).
- On rc=1 print `pre-push: BLOCKED, malicious artifact(s) detected` to
  stderr and exit 1; else `pre-push: clean` and exit 0. `--dry-run` never
  exits nonzero.

**Verify**: `bash scripts/pre-push-hook.sh --dry-run /home/user/workspace/repos/LordoftheBrines` → prints a summary and exits 0. Create a temp dir with a git repo and a malicious `model.pkl` (use the doctest gadget bytes) to prove a real ref push blocks: run the hook with a refs line on stdin where the range contains the file; expected exit 1.

### Step 5: Tests

Append to `test_late2026_campaigns.py`:

```python
class TestHubScan(unittest.TestCase):
    """Hugging Face remote scan: HTTP layer mocked, no network."""
```

1. `test_select_candidates_respects_budget`: entries totalling over the
   cap stop at the cap, order preserved.
2. `test_scan_repo_records_download_errors_fail_closed`: monkeypatch
   `hf_hub_scan.download_file` to raise; result map contains a
   review-tier entry (confidence 0.5, threat_type "Download Error"),
   `is_malicious` False.
3. `test_scan_repo_green_path`: monkeypatch `list_repo_files` and
   `download_file` to return a one-entry tree whose bytes are the
   doctest gadget; the result is malicious via the real detector.
4. `test_cli_fail_on_detection_exit_code`: run
   `subprocess.run([sys.executable, "main.py", tmp_malicious_pkl_path,
   "--fail-on-detection"])` on a written gadget file; assert returncode
   1; same file without the flag returns 0.

Mock with `unittest.mock.patch` on `hf_hub_scan` functions; zero network.

**Verify**: `python3 -m unittest test_late2026_campaigns.TestHubScan -v` → 4 tests pass; full suite → `OK`.

### Step 6: CI workflow for the repo itself

Create `.github/workflows/ci.yml`:

```yaml
name: ci
on:
  push:
  pull_request:
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        python-version: ["3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - run: pip install -r requirements-dev.txt
      - run: python -m unittest discover -p "test_*.py"
```

Create `requirements-dev.txt`:

```
numpy
py7zr
yara-python
```

Confirm these are actually the test dependencies first: run the suite
with `pip install numpy` only in a fresh venv and read the skip/warning
lines (`python3 -m unittest discover -p "test_*.py" 2>&1 | grep -i "skip\|warn" | head`); add exactly what the tests need to run green, nothing
more. Do NOT add torch.

Note in a trailing comment in the YAML: the repo owner pushes this file
manually; until then it is inert.

**Verify**: `python3 -m json.tool action.yml > /dev/null` fails (it is
YAML, not JSON) but `python3 -c "import yaml" 2>/dev/null && python3 -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml')); yaml.safe_load(open('action.yml')); print('YAML OK')"` → `YAML OK`; if PyYAML is not installed locally, verify structure by running the venv matrix locally (the authoritative gate for this plan).

### Step 7: Composite GitHub Action for model repos

Create `action.yml` (repo root):

```yaml
name: "LordofTheBrines model artifact scan"
description: "Static, fail-closed scan of ML artifacts (pickles, model formats, containers, packages) before promotion."
inputs:
  path:
    description: "File or directory to scan"
    required: false
    default: "."
  fail-on-detection:
    description: "Fail the workflow when a malicious artifact is found"
    required: false
    default: "true"
  sarif-output:
    description: "Write SARIF to this path (requires plan 002 outputs)"
    required: false
    default: ""
runs:
  using: "composite"
  steps:
    - uses: actions/setup-python@v5
      with:
        python-version: "3.11"
    - run: pip install numpy py7zr yara-python
      shell: bash
    - run: python main.py "${{ inputs.path }}" --fail-on-detection
      shell: bash
```

Then a conditional SARIF step: when `inputs.sarif-output` is non-empty,
run `python main.py "${{ inputs.path }}" -f sarif -o "${{ inputs.sarif-output }}" --fail-on-detection`. If plan 002 has NOT landed (no `sarif`
format), omit the SARIF step entirely and note the dependency in
`plans/README.md` instead of writing a broken Action. Consumers then add
`uses: github/codeql-action/upload-sarif@v3` in their own workflow (do
not bake that step in; composite actions cannot upload artifacts for the
caller's repo).

**Verify**: `test -f action.yml && grep -q "runs:" action.yml && echo ACTION-OK` → `ACTION-OK`; and the CLI invocations embedded in the Action are exactly reproducible locally: `python3 main.py . --fail-on-detection` from the repo root exits 0 (repo scans clean).

### Step 8: README section

Add ONE new section to `README.md` after the installation section,
titled `### CI, hooks and remote scanning`, containing: the two exit-code
flags with the CI-gate one-liner, the pre-push hook install command (from
the hook's header comment), the Action usage snippet (`- uses: packetmaven/LordofTheBrines@main` as a placeholder with a note that the
owner must push `action.yml` before that reference works), and the
`--hf-repo` usage. Follow README standing rules: no em dashes; keep the
banner byte-identical (verify as in plan 002 Step 8).

**Verify**: the banner/no-em-dash check from plan 002 Step 8 passes; `grep -n "hf-repo" README.md` returns a match.

## Test plan

- `TestHubScan` (4 tests, mocked HTTP) plus CLI exit-code subprocess tests.
- Local 7-venv matrix remains the authoritative CI stand-in until the
  user pushes the workflow file.
- No network in tests, ever (CI runners are flaky and the suite must stay
  hermetic).

## Done criteria

Machine-checkable. ALL must hold:

- [ ] `python3 main.py /tmp/smoke_mal.pkl --fail-on-detection` rc=1; without flag rc=0
- [ ] `python3 -m unittest discover -p "test_*.py"` → `OK` (192+ tests)
- [ ] `bash scripts/pre-push-hook.sh --dry-run .` exits 0 and prints a summary
- [ ] `test -x scripts/pre-push-hook.sh` (executable bit set)
- [ ] `.github/workflows/ci.yml` and `action.yml` parse as YAML (or matrix-green locally when PyYAML is absent)
- [ ] `grep -rn "perpl""exity" . --exclude-dir=.git -i` (pattern is split so this file stays clean; the shell concatenates it) returns nothing; no em dashes in new files
- [ ] No files outside the in-scope list modified; nothing committed or pushed
- [ ] `plans/README.md` status row updated

## STOP conditions

Stop and report back if:

- The positional-path and `--hf-repo` wiring collides with existing
  argument handling in a way that needs restructuring beyond adding one
  branch to `main()`.
- Any test in the suite starts requiring network access after your
  changes (a mock leaked).
- The pre-push hook cannot produce a stable changed-file list because of
  how the local repo diverges from remotes (report the actual git state).
- You find the CLI already has an exit-code mechanism that contradicts
  this plan's assumption (`grep -n "return 1" main.py` shows only the
  invalid-path returns).

## Maintenance notes

- The extension set in `hf_hub_scan.select_candidates` and the hook must
  be updated whenever `main.py`'s supported-extension list grows; a
  reviewer should check they stay in sync (a shared constant is the right
  refactor if it becomes a burden, do it only if trivial).
- The Action pins Python 3.11 for runtime stability; revisit if the
  scanner starts using newer stdlib features.
- Deferred: marketplace publishing, a Docker-based Action variant, and
  `pip install`-based PyPI pre-install scanning (a `pip download` +
  `main.py` wrapper is the natural next plan).
