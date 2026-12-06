#!/usr/bin/env python3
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
        sys.stderr.write(f"agent-secrets-hooks: cannot load the hook package ({exc})\n")
        return 2 if event in POLICY_EVENTS else 1
    return cli_main(args)


if __name__ == "__main__":
    sys.exit(main())
