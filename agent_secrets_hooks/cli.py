"""Command line: install, uninstall, names, check, and the internal `hook` entry."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .hook import evaluate, normalize_event
from .hook import main as hook_main
from .install import InstallError, install, resolve_target, uninstall
from .safe_commands import list_names


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-secrets-hooks",
        description="Claude Code hooks that let an agent see secret names, not values.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def scope_args(p: argparse.ArgumentParser) -> None:
        group = p.add_mutually_exclusive_group(required=True)
        group.add_argument("--user", action="store_true", help="~/.claude/settings.json (all projects)")
        group.add_argument("--project", action="store_true", help=".claude/settings.json (this project, shareable)")
        p.add_argument("--project-dir", help="project root for --project (default: current directory)")
        p.add_argument("--local", action="store_true", help="with --project: use .claude/settings.local.json")
        p.add_argument("--dry-run", action="store_true", help="print what would change, write nothing")

    p_install = sub.add_parser("install", help="copy the hooks and merge them into settings.json")
    scope_args(p_install)
    p_install.add_argument("--python", help="interpreter written into settings.json (default: this one / python3)")
    p_install.add_argument(
        "--skip-skill-hook", action="store_true", help="do not add PreSkillShellCommand (Claude Code < v2.1.332)"
    )

    p_uninstall = sub.add_parser("uninstall", help="remove our hooks, keep everything else")
    scope_args(p_uninstall)

    p_names = sub.add_parser("names", help="print the key names of a .env / JSON / INI / YAML file, never values")
    p_names.add_argument("files", nargs="+")

    p_check = sub.add_parser("check", help="read an event JSON (file or stdin) and print the decision")
    p_check.add_argument("file", nargs="?", default="-")
    p_check.add_argument("--dry-run", action="store_true", help="accepted for clarity: check never changes anything")
    p_check.add_argument("--event", help="override hook_event_name (e.g. PreToolUse)")
    p_check.add_argument("--exit-code", action="store_true", help="exit 1 when the decision is deny or block")

    p_hook = sub.add_parser("hook", help="internal: the entry point called by Claude Code")
    p_hook.add_argument("event", nargs="?", help="pre-tool-use, pre-skill-shell-command, user-prompt-submit, ...")
    return parser


def _cmd_names(files: list[str]) -> int:
    status = 0
    for path in files:
        names, note = list_names(path)
        if len(files) > 1:
            print(f"# {path}")
        if note:
            print(f"# {note}", file=sys.stderr)
            status = 1 if not names else status
        for name in names:
            print(name)
    return status


def _cmd_check(file: str, event: str | None, exit_code: bool) -> int:
    raw = sys.stdin.read() if file == "-" else Path(file).read_text(encoding="utf-8")
    payload = json.loads(raw)
    outcome = evaluate(payload, normalize_event(event) or None)
    print(
        json.dumps(
            {"event": outcome.event, "decision": outcome.decision, "reason": outcome.reason, "output": outcome.output},
            indent=2,
        )
    )
    return 1 if exit_code and outcome.decision in ("deny", "block") else 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "hook":
        return hook_main(args.event)
    if args.command == "names":
        return _cmd_names(args.files)
    if args.command == "check":
        return _cmd_check(args.file, args.event, args.exit_code)
    try:
        target = resolve_target(
            "user" if args.user else "project",
            project_dir=args.project_dir,
            local=args.local,
            python=getattr(args, "python", None),
        )
        if args.command == "install":
            print(install(target, skill_hook=not args.skip_skill_hook, dry_run=args.dry_run))
        else:
            print(uninstall(target, dry_run=args.dry_run))
    except InstallError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
