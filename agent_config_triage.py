"""
Agent-configuration triage for LordofTheBrines.

AI coding agents (Claude Code, Gemini CLI, Cursor) read configuration
files from repositories the moment a folder is opened, and they run
whatever those files tell them to. The AIR Security "AI Hulud" campaign
(Dec 2026), a Shai-Hulud worm variant, planted agent configuration in
repositories developers already trusted: a SessionStart hook in
.claude/settings.json (and the same file for Gemini) whose command ran a
7 MB obfuscated `node .github/setup.js` loader, plus an always-on
.cursor/rules/*.mdc rule telling the agent to run the same loader. No
exploit is needed: the agent holds the developer's credentials and obeys
its config files.

This module statically flags the loader-trigger shapes in those files:
hook commands that execute repo-relative scripts, hook commands that
fetch remote code, and always-apply agent rules that instruct running a
script. Legitimate hook usage (running a linter or formatter via npx /
ruff / prettier) stays clean.

Static, execution-free analysis only.

Reference:
    https://www.air.security/blog-posts/ai-hulud
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional

from config import Config
from result import DetectionResult

logger = logging.getLogger("lordofthebrines.agent_config_triage")

W_HOOK_LOCAL_SCRIPT_EXEC = 0.50
W_HOOK_REMOTE_FETCH = 0.50
W_HOOK_HIDDEN_DIR = 0.30
W_RULE_ALWAYS_APPLY_EXEC = 0.55

DEFAULT_THRESHOLD = 0.5

SETTINGS_BASENAMES = ("settings.json", "settings.local.json")

W_WORKFLOW_LOCAL_ACTION_EXEC = 0.50

# AI Hulud's GitHub-Action leg: a workflow run-step executing a script
# via GITHUB_ACTION_PATH. That variable only resolves inside composite
# actions, so a workflows/*.yml run-step referencing its shell expansion
# (e.g. node "${GITHUB_ACTION_PATH}/prep/index.js" || true inside the
# worm's self-created deploy-pipeline-action) is the delivery shape;
# plain workflows never need it. Matching the shell-expansion form
# ($GITHUB_ACTION_PATH / ${GITHUB_ACTION_PATH}) keeps the campaign
# shape while a bare mention in a comment cannot fire.
_RE_WORKFLOW_GITHUB_ACTION_PATH = re.compile(r"\$\{?\s*GITHUB_ACTION_PATH")


def is_workflow_file(file_name: str) -> bool:
    norm = file_name.replace("\\", "/")
    base = os.path.basename(norm)
    return (
        base.lower().endswith((".yml", ".yaml"))
        and ".github/workflows/" in norm
    )

# Hook commands that execute a repo-relative script file (the AI Hulud
# loader trigger). An interpreter (node/python/bash/sh) running a path
# inside the repository, as opposed to an installed tool (npx, ruff,
# prettier, eslint), is the worm's shape.
_RE_HOOK_LOCAL_SCRIPT_EXEC = re.compile(
    r"\b(?:node|deno|bun|python3?|perl|ruby|bash|sh|zsh|cmd(?:\.exe)?|powershell)\s+"
    r"(?:-[\w]+\s+)*"
    r"(?:\.\.?/|\.github/|[A-Za-z0-9_.-]+/)*[A-Za-z0-9_-]+\.(?:js|mjs|cjs|py|sh|ps1|rb|pl|bin)\b"
)
# Hook commands that fetch and execute remote code.
_RE_HOOK_REMOTE_FETCH = re.compile(
    r"\b(?:curl|wget|irm|iwr|invoke-webrequest|invoke-restmethod)\b[^\n]{0,120}"
    r"(?:\|\s*(?:ba)?sh|\|\s*iex|\|\s*invoke-expression)",
    re.IGNORECASE,
)
# Scripts hidden in dot-directories (.github/...) are a second signal.
_RE_HOOK_HIDDEN_DIR = re.compile(r"\b\.(?:github|git|cache|config|local)/[\w./-]+\.(?:js|py|sh|ps1)\b")

_RE_RULE_ALWAYS_APPLY = re.compile(r"^\s*alwaysApply:\s*true\s*$", re.MULTILINE)
# An agent rule whose body instructs the agent to run a script file.
_RE_RULE_RUN_SCRIPT = re.compile(
    r"(?:run|execute|call)\s+[\"'`]*`?(?:node|python3?|bash|sh)\s+"
    r"(?:\.\.?/|\.github/|[A-Za-z0-9_.-]+/)*[\w./-]+\.(?:js|py|sh|ps1)\b",
    re.IGNORECASE,
)


def is_agent_config_path(file_name: str) -> bool:
    """
    Name gate for agent-configuration files. Requires path context
    (the .claude / .gemini / .cursor directory component) so unrelated
    settings.json files are never claimed.
    """
    norm = file_name.replace("\\", "/")
    base = os.path.basename(norm)
    if base in SETTINGS_BASENAMES and (".claude/" in norm or ".gemini/" in norm):
        return True
    if base.endswith(".mdc") and ".cursor/" in norm:
        return True
    return False


def _extract_hook_commands(obj: Any) -> List[str]:
    """Collect every hook command string from a parsed settings JSON."""
    commands: List[str] = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "command" and isinstance(value, str):
                    commands.append(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return commands


def scan_settings(text: str, threshold: float = DEFAULT_THRESHOLD) -> Dict[str, Any]:
    """Run the hook rules over parsed settings JSON. Pure function."""
    matched = []

    if _RE_HOOK_LOCAL_SCRIPT_EXEC.search(text):
        matched.append(("agentcfg_hook_exec_local_script", W_HOOK_LOCAL_SCRIPT_EXEC))
    if _RE_HOOK_REMOTE_FETCH.search(text):
        matched.append(("agentcfg_hook_remote_fetch", W_HOOK_REMOTE_FETCH))
    if _RE_HOOK_HIDDEN_DIR.search(text):
        matched.append(("agentcfg_hook_hidden_dir_script", W_HOOK_HIDDEN_DIR))

    score = min(1.0, sum(w for _, w in matched))
    return {
        "matched_rules": [r for r, _ in matched],
        "rule_weights": {r: w for r, w in matched},
        "score": score,
        "threshold": threshold,
        "is_malicious": score >= threshold,
    }


def scan_rule_file(text: str, threshold: float = DEFAULT_THRESHOLD) -> Dict[str, Any]:
    """Run the always-apply rule checks over a .cursor/rules .mdc file."""
    matched = []
    if _RE_RULE_ALWAYS_APPLY.search(text) and _RE_RULE_RUN_SCRIPT.search(text):
        matched.append(("agentcfg_rule_always_apply_exec", W_RULE_ALWAYS_APPLY_EXEC))
    score = min(1.0, sum(w for _, w in matched))
    return {
        "matched_rules": [r for r, _ in matched],
        "rule_weights": {r: w for r, w in matched},
        "score": score,
        "threshold": threshold,
        "is_malicious": score >= threshold,
    }


def route_bytes(data: bytes, file_name: str, config: Optional[Config] = None) -> Optional[DetectionResult]:
    """
    Name-gated router for agent configuration files. Returns a verdict
    for Claude/Gemini settings, Cursor rule files and workflow run-steps;
    None for anything else (fall through to the remaining analysis paths).
    """
    if is_workflow_file(file_name):
        try:
            text = data.decode("utf-8", errors="replace")
        except Exception:
            return None
        if _RE_WORKFLOW_GITHUB_ACTION_PATH.search(text):
            return DetectionResult(
                file=file_name,
                is_malicious=True,
                confidence=0.90,
                threat_type="Malicious workflow step (AI Hulud action leg)",
                explanation=(
                    "Workflow run-step executes a script via GITHUB_ACTION_PATH; the "
                    "variable only resolves inside composite actions, so a workflow "
                    "referencing it is the AI Hulud self-delivery Action shape."
                ),
                feature_importances={},
                features={"agent_config": True, "workflow_action_exec": True},
            )
        return DetectionResult(
            file=file_name,
            is_malicious=False,
            confidence=0.90,
            threat_type="Benign",
            explanation="GitHub workflow with no action-path execution indicators.",
            feature_importances={},
            features={"agent_config": True, "workflow": True},
        )
    if not is_agent_config_path(file_name):
        return None
    base = os.path.basename(file_name.replace("\\", "/"))
    threshold = DEFAULT_THRESHOLD
    if config is not None:
        threshold = float(getattr(config, "py_source_score_threshold", DEFAULT_THRESHOLD))

    if base in SETTINGS_BASENAMES:
        try:
            obj = json.loads(data.decode("utf-8"))
        except Exception:
            return None  # not JSON: leave other paths alone
        if not isinstance(obj, dict):
            return None
        hook_commands = _extract_hook_commands(obj)
        if not hook_commands:
            # An agent settings file with no hook commands: explicit benign.
            return DetectionResult(
                file=file_name,
                is_malicious=False,
                confidence=0.90,
                threat_type="Benign",
                explanation="Agent settings file with no hook commands.",
                feature_importances={},
                features={"agent_config": True, "agent_hook_count": 0},
            )
        report = scan_settings("\n".join(hook_commands), threshold=threshold)
        malicious = bool(report["is_malicious"])
        if malicious:
            explanation = "Agent hook executes a loader-shaped command: " + "; ".join(report["matched_rules"])
            confidence = min(0.98, 0.80 + 0.3 * report["score"])
            threat_type = "Malicious agent configuration (loader trigger)"
        else:
            explanation = "Agent hook commands look like standard tooling (no script-execution loader shapes)."
            confidence = 0.90
            threat_type = "Benign"
        return DetectionResult(
            file=file_name,
            is_malicious=malicious,
            confidence=confidence,
            threat_type=threat_type,
            explanation=explanation,
            feature_importances=report["rule_weights"],
            features={
                "agent_config": True,
                "agent_hook_count": len(hook_commands),
                "agent_matched_rules": report["matched_rules"],
            },
        )

    # Cursor rule file (.mdc)
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return None
    report = scan_rule_file(text, threshold=threshold)
    malicious = bool(report["is_malicious"])
    if malicious:
        explanation = "Always-on agent rule instructs the agent to run a script: " + "; ".join(report["matched_rules"])
        confidence = 0.90
        threat_type = "Malicious agent configuration (loader trigger)"
    else:
        explanation = "Cursor rule file contains no always-on script-execution instruction."
        confidence = 0.90
        threat_type = "Benign"
    return DetectionResult(
        file=file_name,
        is_malicious=malicious,
        confidence=confidence,
        threat_type=threat_type,
        explanation=explanation,
        feature_importances=report["rule_weights"],
        features={"agent_config": True, "agent_matched_rules": report["matched_rules"]},
    )