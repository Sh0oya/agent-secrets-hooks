"""Install / uninstall: copy the hook files and merge a `hooks` block into settings.json.

The merge never removes hooks that belong to someone else: handlers are
recognised as ours by the path of our wrapper script.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from .config import claude_home

INSTALL_DIR_NAME = "agent-secrets-hooks"
WRAPPER_NAME = "run_hook.py"
MARKER_FILE = ".installed-by-agent-secrets-hooks"
OURS = f"{INSTALL_DIR_NAME}/{WRAPPER_NAME}"
TIMEOUT_SECONDS = 10


class InstallError(Exception):
    pass


@dataclass
class Target:
    scope: str  # "user" or "project"
    base: Path  # the .claude directory
    settings: Path
    script_ref: str  # how settings.json refers to the wrapper
    python: str

    @property
    def install_dir(self) -> Path:
        return self.base / "hooks" / INSTALL_DIR_NAME


def resolve_target(
    scope: str, project_dir: str | None = None, local: bool = False, python: str | None = None
) -> Target:
    if scope == "user":
        base = claude_home()
        script = (base / "hooks" / INSTALL_DIR_NAME / WRAPPER_NAME).resolve().as_posix()
        interpreter = python or Path(sys.executable).as_posix()
        return Target("user", base, base / "settings.json", script, interpreter)
    root = Path(project_dir or os.getcwd()).resolve()
    base = root / ".claude"
    settings = base / ("settings.local.json" if local else "settings.json")
    script = "${CLAUDE_PROJECT_DIR}/.claude/hooks/" + INSTALL_DIR_NAME + "/" + WRAPPER_NAME
    return Target("project", base, settings, script, python or "python3")


def hooks_block(target: Target, skill_hook: bool = True) -> dict:
    def handler(event_arg: str, policy: bool) -> dict:
        entry = {
            "type": "command",
            "command": target.python,
            "args": [target.script_ref, "hook", event_arg],
            "timeout": TIMEOUT_SECONDS,
        }
        if policy:
            entry["onFailure"] = "block"
        return entry

    block = {
        "PreToolUse": [{"matcher": "Bash|PowerShell|Read|Grep", "hooks": [handler("pre-tool-use", True)]}],
        "UserPromptSubmit": [{"hooks": [handler("user-prompt-submit", False)]}],
        "PostToolUse": [{"hooks": [handler("post-tool-use", False)]}],
        "Stop": [{"hooks": [handler("stop", False)]}],
    }
    if skill_hook:
        block["PreSkillShellCommand"] = [
            {"matcher": "Bash|PowerShell", "hooks": [handler("pre-skill-shell-command", True)]}
        ]
    return block


# Reading and merging settings.json


def _is_ours(handler: object) -> bool:
    return OURS in json.dumps(handler).replace("\\\\", "/")


def load_settings(path: Path) -> dict:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise InstallError(f"{path} is not valid JSON ({exc}); fix it first, nothing was changed") from exc
    if not isinstance(data, dict):
        raise InstallError(f"{path} must contain a JSON object; nothing was changed")
    return data


def remove_ours(settings: dict) -> int:
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return 0
    removed = 0
    for event in list(hooks):
        groups = hooks[event]
        if not isinstance(groups, list):
            continue
        kept_groups = []
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                kept_groups.append(group)
                continue
            handlers = [h for h in group["hooks"] if not _is_ours(h)]
            removed += len(group["hooks"]) - len(handlers)
            if handlers:
                group["hooks"] = handlers
                kept_groups.append(group)
            elif not group["hooks"]:
                kept_groups.append(group)
        if kept_groups:
            hooks[event] = kept_groups
        else:
            del hooks[event]
    if not hooks:
        del settings["hooks"]
    return removed


def merge(settings: dict, block: dict) -> dict:
    remove_ours(settings)
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise InstallError('"hooks" in settings.json is not an object; nothing was changed')
    for event, groups in block.items():
        existing = hooks.setdefault(event, [])
        if not isinstance(existing, list):
            raise InstallError(f'"hooks.{event}" in settings.json is not a list; nothing was changed')
        existing.extend(groups)
    return settings


def write_settings(path: Path, settings: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + ".bak"))
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(settings, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


# Installed files


# Same content as hooks/run_hook.py in the repository (a test keeps them in sync).
WRAPPER_SOURCE = '''#!/usr/bin/env python3
"""Entry point that Claude Code runs for agent-secrets-hooks.

Policy events fail closed: if the package cannot be loaded, this wrapper
exits 2, which blocks the tool call or the skill command.
"""

import os
import sys

POLICY_EVENTS = {"pre-tool-use", "pre-skill-shell-command"}


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path[:0] = [here, os.path.dirname(here)]
    args = sys.argv[1:]
    try:
        from agent_secrets_hooks.cli import main as cli_main
    except Exception as exc:  # noqa: BLE001
        event = args[1] if len(args) > 1 and args[0] == "hook" else ""
        sys.stderr.write(f"agent-secrets-hooks: cannot load the hook package ({exc})\\n")
        return 2 if event in POLICY_EVENTS else 1
    return cli_main(args)


if __name__ == "__main__":
    sys.exit(main())
'''


def copy_files(target: Target) -> None:
    dest = target.install_dir
    package_src = Path(__file__).resolve().parent
    package_dest = dest / "agent_secrets_hooks"
    if package_dest.exists():
        shutil.rmtree(package_dest)
    package_dest.mkdir(parents=True)
    for file in package_src.glob("*.py"):
        shutil.copy2(file, package_dest / file.name)
    (dest / WRAPPER_NAME).write_text(WRAPPER_SOURCE, encoding="utf-8")
    (dest / MARKER_FILE).write_text("Installed by agent-secrets-hooks. Safe to delete with `uninstall`.\n", "utf-8")


# Commands


def install(target: Target, skill_hook: bool = True, dry_run: bool = False) -> str:
    settings = load_settings(target.settings)
    merged = merge(settings, hooks_block(target, skill_hook))
    if dry_run:
        return json.dumps({"hooks": {k: v for k, v in merged["hooks"].items()}}, indent=2)
    copy_files(target)
    write_settings(target.settings, merged)
    lines = [
        f"Installed agent-secrets-hooks ({target.scope}).",
        f"  hook files: {target.install_dir.as_posix()}",
        f"  settings:   {target.settings.as_posix()} (other hooks kept; backup saved as .bak)",
        "Open Claude Code and run /hooks to check that the hooks are listed.",
    ]
    if skill_hook:
        lines.append(
            "PreSkillShellCommand needs Claude Code v2.1.332 or later (use --skip-skill-hook on older versions)."
        )
    return "\n".join(lines)


def uninstall(target: Target, dry_run: bool = False) -> str:
    settings = load_settings(target.settings)
    removed = remove_ours(settings)
    if dry_run:
        return f"Would remove {removed} hook handler(s) from {target.settings.as_posix()}"
    if removed:
        write_settings(target.settings, settings)
    if (target.install_dir / MARKER_FILE).is_file():
        shutil.rmtree(target.install_dir)
    return f"Removed {removed} hook handler(s) from {target.settings.as_posix()}; other hooks were left untouched."
