"""Optional configuration file: agent-secrets-hooks.json.

Locations, all optional and merged in this order:

1. ``~/.claude/agent-secrets-hooks.json`` (user)
2. ``<project>/.claude/agent-secrets-hooks.json`` (project)
3. the file named by ``$AGENT_SECRETS_HOOKS_CONFIG``

A project file sits in the repository the agent can edit, so it may only
make the policy stricter (add sensitive names and paths) or turn off prompt
detectors. Allow-listing a file name is honoured only from the user file or
the environment variable.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .detect import Policy


def claude_home() -> Path:
    override = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(override).expanduser() if override else Path.home() / ".claude"


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _strings(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v).lower() for v in value if isinstance(v, str) and v.strip()]


def load_policy(project_dir: str | None = None) -> Policy:
    policy = Policy()
    sources: list[tuple[dict, bool]] = [(_read(claude_home() / "agent-secrets-hooks.json"), True)]
    project = project_dir or os.environ.get("CLAUDE_PROJECT_DIR")
    if project:
        sources.append((_read(Path(project) / ".claude" / "agent-secrets-hooks.json"), False))
    explicit = os.environ.get("AGENT_SECRETS_HOOKS_CONFIG")
    if explicit:
        sources.append((_read(Path(explicit).expanduser()), True))

    for data, trusted in sources:
        policy.sensitive_names.extend(_strings(data.get("sensitive_names")))
        policy.sensitive_paths.extend(_strings(data.get("sensitive_paths")))
        policy.disabled_detectors.update(_strings(data.get("disabled_detectors")))
        if trusted:
            policy.allowed_names.extend(_strings(data.get("allowed_names")))
            if data.get("prompt_scan") is False:
                policy.prompt_scan = False
            if data.get("output_scan") is False:
                policy.output_scan = False
    return policy
