"""
Git history scanning for LordofTheBrines.

Two campaigns in the late-2026 window exploited the fact that reviewers
and scanners only look at the working tree or a single commit:

- The Kaggle GPU-miner repository rotated its encrypted payloads across
  130 scripted commits; a head-only scan goes stale within a day.
- The Nx Console compromise (TeamPCP) hosted its dropper in an orphan
  git commit with zero parents, unreachable from any branch.

This module walks every object in a repository, all blobs reachable
from any ref plus the unreachable objects git fsck reports, dedupes by
blob hash, scans each unique blob with the detector, and reports which
commits introduced each finding (via git log --find-object, best
effort). Nothing is executed; only git plumbing commands are run.

References:
    https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle
    https://phoenix.security/vs-code-extension-malware-github-breach-teampcp-2026/
"""

import logging
import subprocess
from typing import Any, Dict, List, Optional

logger = logging.getLogger("lordofthebrines.git_history_scan")

_MAX_BLOBS = 20000


def _git(repo: str, *args: str, input_bytes: Optional[bytes] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", repo, *args],
        capture_output=True,
        input=input_bytes,
    )


def _read_blobs_batch(repo: str, shas: List[str]) -> Dict[str, bytes]:
    """
    Read many blobs with `git cat-file --batch`. Chunked so peak memory
    stays bounded on large repositories (each call buffers only one
    chunk's worth of object bytes).
    """
    blobs: Dict[str, bytes] = {}
    CHUNK = 512
    for i in range(0, len(shas), CHUNK):
        chunk = shas[i : i + CHUNK]
        proc = _git(repo, "cat-file", "--batch", input_bytes=("\n".join(chunk) + "\n").encode())
        out = proc.stdout
        pos = 0
        while pos < len(out):
            j = out.find(b"\n", pos)
            if j < 0:
                break
            header = out[pos:j].decode("utf-8", errors="replace").split()
            if len(header) < 3:
                break
            sha, obj_type, size = header[0], header[1], header[2]
            pos = j + 1
            if obj_type == "missing":
                continue
            try:
                n = int(size)
            except ValueError:
                break
            content = out[pos : pos + n]
            pos += n + 1  # content plus trailing newline
            if obj_type == "blob":
                blobs[sha] = content
    return blobs


def _find_introducing_commits(repo: str, sha: str) -> List[str]:
    """Best-effort: which commits contain the object."""
    try:
        proc = _git(repo, "log", "--all", "--format=%H %s", "--find-object", sha)
        lines = proc.stdout.decode("utf-8", errors="replace").strip().splitlines()
        return [line[:100] for line in lines[:5] if line]
    except Exception:
        return []


def scan_history(repo_path: str, detector) -> List[Dict[str, Any]]:
    """
    Scan every unique blob in a git repository (reachable history plus
    unreachable objects). Returns a list of finding dicts with the
    path, object sha, source, DetectionResult and introducing commits.
    """
    findings: List[Dict[str, Any]] = []

    # 1. Reachable objects, with their last-known path.
    entries: Dict[str, str] = {}
    proc = _git(repo_path, "rev-list", "--all", "--objects")
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        parts = line.split(" ", 1)
        if not parts or not parts[0]:
            continue
        sha = parts[0]
        path = parts[1].strip() if len(parts) > 1 else ""
        if sha not in entries or (path and not entries[sha]):
            entries[sha] = path
    shas = [sha for sha in entries if len(sha) == 40][:_MAX_BLOBS]

    # 2. Unreachable objects (orphan commits, dropped blobs). Orphan
    # commits are walked so their blobs recover the original paths;
    # the TeamPCP dropper lived in an orphan commit unreachable from any
    # branch.
    unreachable: List[str] = []
    unreachable_commits: List[str] = []
    try:
        proc = _git(repo_path, "fsck", "--full", "--unreachable", "--no-reflogs")
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 3 or parts[0] not in ("unreachable", "dangling"):
                continue
            obj_type, sha = parts[1], parts[2].strip()
            if len(sha) != 40:
                continue
            unreachable.append(sha)
            if obj_type == "commit":
                unreachable_commits.append(sha)
    except Exception as e:
        logger.debug(f"fsck failed: {e}")

    for commit_sha in unreachable_commits:
        # rev-list --objects on an unreachable commit still yields its
        # blobs WITH paths, even though no ref reaches the commit.
        proc = _git(repo_path, "rev-list", "--objects", commit_sha)
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split(" ", 1)
            if not parts or not parts[0]:
                continue
            sha = parts[0]
            path = parts[1].strip() if len(parts) > 1 else ""
            if len(sha) == 40 and sha not in entries:
                unreachable.append(sha)
                entries[sha] = path

    unreachable_set = set(unreachable)
    for sha in unreachable:
        if sha not in entries:
            entries[sha] = ""

    all_shas = list(entries.keys())[: 2 * _MAX_BLOBS]
    blobs = _read_blobs_batch(repo_path, all_shas)

    for sha, path in entries.items():
        data = blobs.get(sha)
        if data is None:
            continue
        name = path or sha
        try:
            result = detector.scan_data(data, name)
        except Exception as e:
            logger.debug(f"history scan failed for {name}: {e}")
            continue
        if result.is_malicious:
            result.features["git_object_sha"] = sha
            result.features["git_object_source"] = "unreachable" if sha in unreachable_set else "history"
            findings.append(
                {
                    "path": name,
                    "sha": sha,
                    "source": "unreachable" if sha in unreachable_set else "history",
                    "result": result,
                    "commits": _find_introducing_commits(repo_path, sha) if sha not in unreachable_set else [],
                }
            )
    return findings
