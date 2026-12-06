"""Names-only fallbacks: what the agent should run instead of a blocked call."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_KEY_FILE = re.compile(r"(?i)(\.pem|\.key|\.p12|\.pfx|\.jks|\.keystore|(^|[\\/])id_(rsa|dsa|ecdsa|ed25519)(_sk)?)$")


# The command the agent can run


def _quote(path: str) -> str:
    return '"' + path.replace('"', '\\"') + '"'


def names_command(target: str) -> str:
    """Return the command that prints only the key names of ``target``."""
    package_dir = Path(__file__).resolve().parent
    wrapper = package_dir.parent / "run_hook.py"
    python = Path(sys.executable).as_posix() if sys.executable else "python3"
    if wrapper.is_file():
        return f"{_quote(python)} {_quote(wrapper.as_posix())} names {_quote(target)}"
    return f"python3 -m agent_secrets_hooks names {_quote(target)}"


def is_names_command(words: list[str]) -> bool:
    """True when the words are this tool's own `names` sub-command."""
    lowered = [w.lower().replace("\\", "/") for w in words]
    for idx, word in enumerate(lowered[:-1]):
        nxt = lowered[idx + 1]
        if nxt != "names":
            continue
        if word.endswith("agent-secrets-hooks/run_hook.py") or word.endswith("hooks/run_hook.py"):
            return True
        if word in ("agent_secrets_hooks", "agent-secrets-hooks") or word.endswith("/agent-secrets-hooks"):
            return True
    return False


ENV_NAMES_BASH = "compgen -e    (or: env | cut -d= -f1)"
ENV_NAMES_POWERSHELL = "Get-ChildItem env: | Select-Object -ExpandProperty Name"


def env_names_hint(dialect: str) -> str:
    if dialect == "powershell":
        return ENV_NAMES_POWERSHELL
    return ENV_NAMES_BASH


def presence_hint(name: str, dialect: str) -> str:
    if dialect == "powershell":
        return f"Test-Path env:{name}"
    return f'[ -n "${{{name}:-}}" ] && echo "{name} is set"'


def file_hint(target: str) -> str:
    if _KEY_FILE.search(target.strip("\"'")):
        return (
            f"`ls -l {target}` confirms it exists; `ssh-keygen -lf {target}` prints a key fingerprint; "
            f"`openssl x509 -noout -subject -in {target}` describes a certificate. None of them print the key."
        )
    return names_command(target) + "    (prints key names only)"


# CLI-specific value dumps

# (rule id, regex over the normalised segment, what it does, safe alternative)
VALUE_COMMANDS: list[tuple[str, re.Pattern[str], str, str]] = [
    (
        "vercel-env-pull",
        re.compile(r"^vercel env (pull|get)\b"),
        "`vercel env pull` writes every value to a local file",
        "vercel env ls",
    ),
    (
        "heroku-config",
        re.compile(r"^heroku config(:get)?(\s|$)"),
        "`heroku config` prints every config var value",
        "heroku config --json | jq -r 'keys[]'",
    ),
    (
        "railway-variables",
        re.compile(r"^railway (variables|vars)\b"),
        "`railway variables` prints values",
        "open the Railway dashboard to check variable names",
    ),
    (
        "netlify-env-get",
        re.compile(r"^netlify env:get\b"),
        "`netlify env:get` prints a value",
        "netlify env:list (check the names; avoid --plain)",
    ),
    (
        "gh-auth-token",
        re.compile(r"^gh auth (token\b|status\b.*(--show-token|\s-t\b))"),
        "this prints the GitHub token",
        "gh auth status",
    ),
    (
        "gcloud-print-token",
        re.compile(r"^gcloud auth (application-default )?print-(access|identity)-token\b"),
        "this prints a Google Cloud token",
        "gcloud auth list",
    ),
    (
        "az-access-token",
        re.compile(r"^az account get-access-token\b"),
        "this prints an Azure access token",
        "az account show --query user",
    ),
    (
        "aws-credentials",
        re.compile(r"^aws (configure (get|export-credentials)\b|sts get-session-token\b|ecr get-login-password\b)"),
        "this prints AWS credentials",
        "aws configure list    (keys are masked)",
    ),
    (
        "kubectl-secret",
        re.compile(r"^kubectl get secrets?\b.*(-o|--output)[ =]?(yaml|json|jsonpath|go-template)"),
        "this prints Kubernetes secret data",
        "kubectl describe secret <name>    (shows keys and sizes, not values)",
    ),
    (
        "op-reveal",
        re.compile(r"^op (read\b|item get\b.*--reveal)"),
        "this prints a 1Password secret",
        "op item list",
    ),
    (
        "doppler-secrets",
        re.compile(r"^doppler secrets(?!.*--only-names)(\s|$)"),
        "this prints Doppler secret values",
        "doppler secrets --only-names",
    ),
    (
        "n8n-decrypted",
        re.compile(r"^n8n export:credentials\b.*--decrypted"),
        "this exports n8n credentials in clear text",
        "n8n export:credentials --all --output=<dir>    (without --decrypted, values stay encrypted)",
    ),
    (
        "macos-keychain",
        re.compile(r"^security find-(generic|internet)-password\b.*\s-[wg]\b"),
        "this prints a keychain password",
        "security find-generic-password -s <service>    (without -w or -g)",
    ),
]


# The `names` sub-command


def _dotenv_names(text: str) -> list[str]:
    names: list[str] = []
    in_multiline: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if in_multiline:
            if stripped.endswith(in_multiline):
                in_multiline = None
            continue
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].lstrip()
        if "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        if not _IDENT.match(key):
            continue
        names.append(key)
        value = value.strip()
        if value[:1] in ('"', "'") and (len(value) == 1 or not value.endswith(value[0])):
            in_multiline = value[0]
    return names


def _json_names(data: object, prefix: str = "", depth: int = 0) -> list[str]:
    names: list[str] = []
    if depth > 6:
        return names
    if isinstance(data, dict):
        for key, value in data.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            names.append(path)
            names.extend(_json_names(value, path, depth + 1))
    elif isinstance(data, list):
        for idx, value in enumerate(data[:50]):
            names.extend(_json_names(value, f"{prefix}[{idx}]", depth + 1))
    return names


def _ini_names(text: str) -> list[str]:
    names: list[str] = []
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            names.append(f"[{section}]")
            continue
        for sep in ("=", ":"):
            if sep in stripped:
                key = stripped.split(sep, 1)[0].strip()
                if key:
                    names.append(f"[{section}] {key}" if section else key)
                break
    return names


def _yaml_names(text: str) -> list[str]:
    names: list[str] = []
    stack: list[tuple[int, str]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.match(r"^(\s*)(?:-\s+)?([^\s:#][^:#]*?)\s*:(\s|$)", line)
        if not match:
            continue
        indent = len(match.group(1))
        key = match.group(2).strip().strip("\"'")
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
        names.append(".".join(k for _, k in stack))
    return names


def list_names(path: str) -> tuple[list[str], str | None]:
    """Return (names, note). Never returns values."""
    target = Path(os.path.expanduser(path))
    if _KEY_FILE.search(path):
        return [], "this is a key or certificate file: it has no names to list"
    try:
        text = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], f"cannot read {path}: {exc.strerror or exc}"
    if "-----BEGIN" in text and "PRIVATE KEY" in text:
        return [], "this file contains a private key: it has no names to list"
    suffix = target.suffix.lower()
    if suffix == ".json":
        try:
            return _json_names(json.loads(text)), None
        except ValueError:
            return [], "not valid JSON"
    if suffix in (".yml", ".yaml"):
        return _yaml_names(text), None
    if re.search(r"^\s*\[[^\]]+\]\s*$", text, re.MULTILINE):
        return _ini_names(text), None
    return _dotenv_names(text), None
