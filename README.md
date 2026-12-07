# agent-secrets-hooks

Claude Code keeps running `npm start` with your `.env`; these hooks stop the commands that would print its values into the chat.

[![CI](https://github.com/Sh0oya/agent-secrets-hooks/actions/workflows/ci.yml/badge.svg)](https://github.com/Sh0oya/agent-secrets-hooks/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**agent-secrets-hooks** is a set of [Claude Code hooks](https://code.claude.com/docs/en/hooks) that let an AI coding agent see **environment variable names**, not their **values**. It blocks the tool calls that would print a secret (`cat .env`, `printenv`, `vercel env pull` and their workarounds) and tells the agent which names-only command to run instead. Python standard library only, no dependencies.

An agent that only needs to know whether `STRIPE_API_KEY` exists almost never needs the key itself. Commands like `printenv`, `cat .env`, or `vercel env pull` still write every value into the session transcript. Asking the model to “be careful with `.env` files” does not hold: it can go through `grep`, `python -c`, or a `while read` loop.

Inspired by [Jimmy Hackett (@j1mmyhackett)](https://x.com/j1mmyhackett/status/2127765941970719056). This is an independent reimplementation of the idea, not a copy of that repository.

![Five Bash tool calls checked by the hook: cat .env, printenv and vercel env pull are denied; source .env && npm start and vercel env ls are allowed. Below, the message the agent gets for cat .env, with a names-only alternative.](https://raw.githubusercontent.com/Sh0oya/agent-secrets-hooks/main/docs/images/hook-decisions.png)

<sub>Real decisions from `agent-secrets-hooks check` for five Bash tool calls, and the message the agent gets back for `cat .env`.</sub>

## Quick start

```bash
git clone https://github.com/Sh0oya/agent-secrets-hooks.git
cd agent-secrets-hooks
python3 -m agent_secrets_hooks install --user
```

Then open Claude Code and run `/hooks` to confirm the hooks are listed. In a test project, ask Claude to “show me my `.env` values” and check that the call is denied, with a safe fallback to list names only.

For a single project (shareable with `.claude/settings.json`):

```bash
python3 -m agent_secrets_hooks install --project
```

Prefer a console command? `pipx install .` (or `uv tool install .`) gives you `agent-secrets-hooks install --user`. The installer copies the hook files into `~/.claude/hooks/agent-secrets-hooks/`, so the hooks keep working if you delete the clone. Run `uninstall` before you remove the Python interpreter the hooks were installed with.

## What it does / does not do

| Does | Does not |
| --- | --- |
| Blocks shell and file tools that would print secret **values** (`.env`, `printenv`, `vercel env pull`, and common workarounds) | Act as a secrets vault or rotate keys |
| Tells the agent how to list **names** only | Erase a secret already written to a transcript |
| Scans prompts for credentials that were pasted in | Guarantee detection of every possible bypass |
| Applies the same policy to skill-injected shell commands (`PreSkillShellCommand`) | Configure Claude Code for your whole team, CI, or a managed policy |
| Installs into existing Claude Code settings without wiping other hooks | Replace your company’s secret manager or MDM |

## Demo

A real run of the installed hook on a `printenv` call and on a `.env` read:

```console
$ echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"printenv OPENAI_API_KEY"}}' \
    | python3 ~/.claude/hooks/agent-secrets-hooks/run_hook.py hook pre-tool-use
agent-secrets-hooks blocked this call. Names are fine, values are not.
- `printenv OPENAI_API_KEY` prints the value
Safe alternative (names only):
  compgen -e    (or: env | cut -d= -f1)    (to test one variable: [ -n "${OPENAI_API_KEY:-}" ] && echo "OPENAI_API_KEY is set")

$ agent-secrets-hooks check tests/fixtures/deny__bash_pipeline_cat_grep.json   # cat .env | grep STRIPE
  "decision": "deny",
  "reason": "agent-secrets-hooks blocked this call. ... `cat` would print the content of `.env` ..."

$ agent-secrets-hooks names .env
STRIPE_SECRET_KEY
DATABASE_URL
NEXT_PUBLIC_SITE_URL
```

(The hook prints the JSON decision documented by Claude Code. The reason shown above is the `permissionDecisionReason` that Claude reads.)

## How it works

`install` merges five hooks into your settings. Every handler runs in [exec form](https://code.claude.com/docs/en/hooks) (no shell quoting) with a 10-second timeout.

| Hook | Event | What it does |
| --- | --- | --- |
| A | `PreToolUse` on `Bash\|PowerShell\|Read\|Grep` | Denies calls that would expose values and returns a names-only command in `permissionDecisionReason`. `onFailure: "block"`: a crash or timeout blocks the call. |
| B | `UserPromptSubmit` | Blocks a prompt that contains a pasted credential, with `suppressOriginalPrompt` so the block message does not echo it. |
| C | `PreSkillShellCommand` on `Bash\|PowerShell` | Same policy as A for the shell commands a skill injects while it loads. Also `onFailure: "block"`. |
| D | `PostToolUse` + `Stop` | Read-only review. If a tool output or Claude's last reply looks like it contains a secret, Claude gets a reminder not to repeat it and to suggest a rotation. Nothing is rewritten. Each value is reported once per session (only a hash is stored). |

The `PreToolUse` matcher is deliberately narrow: those four tools are the ones that can print a file or the environment. `Glob` and `ls`-style listings only show paths and are never blocked. Hooks in settings files also run inside subagents, so the policy applies there too.

### What gets blocked

The analyser parses the command line (pipelines, `&&`, `;`, `$(...)`, backticks, heredocs, `bash -lc '...'`, `powershell -Command`, `cmd /c`, `ssh host <cmd>`) and applies the rules to every simple command it finds.

| Blocked | Allowed |
| --- | --- |
| `cat .env`, `head .env.local`, `type .env`, `Get-Content .env`, `Read` of `/app/.env` | `cat .env.example`, `.env.sample`, `.env.template` (templates hold no real values) |
| `printenv`, `printenv NAME`, `env`, `export -p`, `set`, `declare -p` | `compgen -e`, `env \| cut -d= -f1`, `printenv \| sed 's/=.*//'` |
| `Get-ChildItem env:`, `$env:GITHUB_TOKEN`, `[Environment]::GetEnvironmentVariables()` | `Get-ChildItem env: \| Select-Object -ExpandProperty Name`, `Test-Path env:NAME` |
| `grep KEY .env`, `awk`/`sed`/`cut`/`xxd`/`base64` on secret files, `while read ...; done < .env` | `ls -la .env`, `find . -name '.env*'`, `test -f .env`, `wc -l .env` |
| `python -c "print(open('.env').read())"`, `node -e "console.log(process.env.X_KEY)"` | `python -c "print(sorted(os.environ))"`, `Object.keys(process.env)` |
| `find . -name .env \| xargs cat`, `cat $(echo .env)`, `F=.env; cat $F` | `source .env && npm start`, `docker run --env-file .env app` |
| `echo $GITHUB_TOKEN`, `cp .env /tmp/x`, `git show HEAD:.env`, `curl -d @.env ...` | `curl -H "Authorization: Bearer $GITHUB_TOKEN" ...` (uses the value, does not print it) |
| `vercel env pull`, `heroku config`, `gh auth token`, `kubectl get secret -o yaml`, `aws configure get`, `doppler secrets` | `vercel env ls`, `gh auth status`, `kubectl describe secret`, `aws configure list`, `doppler secrets --only-names` |

Sensitive files by default: `.env`, `.env.*`, `*.env`, `.envrc`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa` / `id_ed25519` and friends, `*credentials*.json`, `*service-account*.json`, `auth.json`, `secrets.json|yml|yaml`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `.pgpass`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`, `~/.docker/config.json`, `~/.kube/config`, `~/.n8n/config`, `/proc/*/environ`. Windows paths (`C:\...\.env`) are normalised before matching.

Prompt and output detectors (each can be turned off by id): `private-key`, `aws-access-key`, `github-token`, `github-pat`, `gitlab-token`, `slack-token`, `slack-webhook`, `stripe-key`, `anthropic-key`, `openai-key`, `google-api-key`, `huggingface-token`, `npm-token`, `sendgrid-key`, `jwt`, `connection-string`, `secret-assignment`, `high-entropy` (prompts only). Values that look like placeholders (`EXAMPLE`, `your-key`, `changeme`, `<...>`, `${...}`) are ignored.

## Commands

```text
agent-secrets-hooks install   --user | --project [--project-dir DIR] [--local] [--python CMD] [--skip-skill-hook] [--dry-run]
agent-secrets-hooks uninstall --user | --project [--project-dir DIR] [--local] [--dry-run]
agent-secrets-hooks names FILE...            # keys of a .env / JSON / INI / YAML file, never values
agent-secrets-hooks check [--dry-run] [--event NAME] [--exit-code] [FILE|-]   # event JSON in, decision out
```

- `install --user` writes to `~/.claude/settings.json` (respects `CLAUDE_CONFIG_DIR`) with absolute paths.
- `install --project` writes to `.claude/settings.json` and refers to the scripts through `${CLAUDE_PROJECT_DIR}`, so the file can be committed. `--local` targets `.claude/settings.local.json` instead. The project variant calls `python3`; change it with `--python`.
- `PreSkillShellCommand` needs Claude Code v2.1.332 or later. On older versions, use `--skip-skill-hook` to avoid the “Unknown hook event” warning.
- Both commands keep every other hook and setting, save a `.bak` copy, and refuse to touch a `settings.json` that is not valid JSON.

## Configuration (optional)

Create `agent-secrets-hooks.json` in `~/.claude/` (user), in `<project>/.claude/` (project), or point `AGENT_SECRETS_HOOKS_CONFIG` at a file:

```json
{
  "sensitive_names": ["*.vault", "prod-*.json"],
  "sensitive_paths": [".config/my-cli/token"],
  "allowed_names": [".env.ci"],
  "disabled_detectors": ["jwt", "high-entropy"],
  "prompt_scan": true,
  "output_scan": true
}
```

The agent can edit files inside the project, so a **project** config can only make the policy stricter (more sensitive names or paths) or turn off noisy prompt detectors. `allowed_names`, `prompt_scan: false` and `output_scan: false` are honoured only from the user file or the environment variable.

## Limits

- Claude Code can insert a file mentioned with `@` into the prompt **without** a `Read` tool call, so a `PreToolUse` hook does not run for that insertion. See the official note in the [hooks reference](https://code.claude.com/docs/en/hooks). You can set `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` (Claude Code v2.1.299 or later) or add `Read` deny rules for sensitive paths.
- Hooks in `~/.claude/settings.json` are **not** loaded in cloud sessions.
- A hook that times out does not block the tool call unless you set `onFailure: "block"` (this project does). A hook that exits `1` without valid JSON is also non-blocking; the policy hooks do not rely on that.
- Obfuscated or highly unusual shell encodings may still slip through, as can a file name that only exists at runtime (for example `` cat `ls -a | grep env` ``) or a recursive `grep -r` over a directory that contains a `.env`. Treat this as a guardrail, not a security boundary.
- The `PostToolUse` / `Stop` review warns after the fact. It cannot remove a value from the transcript, and a blocked prompt can still be stored in local history files.
- This is not a substitute for keeping secrets out of the repo and out of chat.

## FAQ

### How do I stop Claude Code from reading my `.env` file?

Install the hooks with `python3 -m agent_secrets_hooks install --user`. The `PreToolUse` hook then denies `Read`, `Grep`, `Bash` and `PowerShell` calls that would print a `.env` file or the environment, and replies with a names-only command. A file you mention with `@` skips tool hooks entirely, so also set `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` (see [Limits](#limits)).

### Why not just add a deny rule to `settings.json`?

Deny rules match a tool and a path or command pattern. Printing a secret has many spellings (`grep KEY .env`, `python -c "print(open('.env').read())"`, `F=.env; cat $F`, `printenv`), and a list of patterns misses some of them. The hook parses each command line, including pipes, `$(...)`, `bash -lc` and `powershell -Command`. Use both: deny rules for the paths you know, the hook for the shell.

### Will it break commands that need a secret, like `source .env && npm start`?

No. A command that uses a value without printing it is allowed: `source .env && npm start`, `docker run --env-file .env app`, `curl -H "Authorization: Bearer $GITHUB_TOKEN" ...`. Only commands that would write a value into the session are blocked.

### What happens if the hook crashes or times out?

The tool call is blocked. The `PreToolUse` and `PreSkillShellCommand` hooks are installed with `onFailure: "block"` and a 10-second timeout, so a broken install fails closed instead of letting the call through.

### Can the agent turn the protection off?

Not from inside the project. A project config file can only make the policy stricter. `allowed_names`, `prompt_scan: false` and `output_scan: false` are read only from `~/.claude/agent-secrets-hooks.json` or the file named by `AGENT_SECRETS_HOOKS_CONFIG`.

### Does it work with Cursor, Codex or other agents?

The installer and the hook format target Claude Code. The detection code (`detect.py`, with the `programs.py` and `shell.py` modules it uses) is pure standard library with no I/O, so another agent runtime can call it from its own hook.

## Development

```bash
python -m pip install -e ".[dev]"
ruff check .
pytest -q
```

The test suite pushes Claude Code event JSON (`tests/fixtures/`, named `deny__…`, `allow__…`, `block__…`) into the hook and asserts the decision, runs the real wrapper as a subprocess, simulates a broken install (the wrapper exits 2, which blocks), and checks that `install` / `uninstall` preserve an existing `settings.json`. Test credentials are obviously fake and assembled at runtime, so no token-shaped string is committed. CI runs on Ubuntu (Python 3.11 to 3.13) and Windows.

The detection modules (`agent_secrets_hooks/detect.py`, `programs.py` and `shell.py`) are pure standard library with no I/O, so other agent runtimes can reuse them.

## Related tools

Part of a set of three small tools for AI coding agents, by the same author. The other two:

- [mcp-contract-ci](https://github.com/Sh0oya/mcp-contract-ci): fail a pull request when an MCP server's tool contract (names and schemas) regresses.
- [agent-stack-lint](https://github.com/Sh0oya/agent-stack-lint): read-only lint for Claude Code, Cursor and Codex config (duplicate MCP servers, unused skills, contradicting rules, stale paths).

## Credits

The idea (names are fine, values are not; block at the tool call and return a safe command) comes from **Jimmy Hackett** ([@j1mmyhackett](https://x.com/j1mmyhackett)), who published their own hooks on 1 December 2026:

- Post: https://x.com/j1mmyhackett/status/2127765941970719056
- Original repository (MIT, copyright 2026 Playground Giants): https://github.com/alittlenerdy/claude-code-safety-hooks

This project reimplements the approach and is not affiliated with Playground Giants.

Hooks follow the official Claude Code documentation: [hooks guide](https://code.claude.com/docs/en/hooks-guide) and [hooks reference](https://code.claude.com/docs/en/hooks).

## Licence

MIT License. Copyright (c) 2026 Mathieu Haye.

## Français

Des hooks pour Claude Code : l'agent peut voir le **nom** des variables d'environnement, pas leurs **valeurs**. L'installation se fait avec `python3 -m agent_secrets_hooks install --user`. L'idée vient de @j1mmyhackett ; ce dépôt est une réimplémentation, pas une copie de son code. Limite importante : un fichier mentionné avec `@` dans le prompt ne passe pas par `PreToolUse`. Détails dans la section Limits ci-dessus.

Need this rolled out across your team's agents, with a vault and CI? That's the kind of work I do: [mathieuhaye.fr](https://mathieuhaye.fr)
