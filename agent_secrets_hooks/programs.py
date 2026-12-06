"""Lookup tables and small text helpers for the policy rules in detect.py.

Default sensitive file patterns, how common programs treat their arguments,
and the patterns that spot environment access in inline code. Pure, no I/O.
"""

from __future__ import annotations

import re

from .shell import POWERSHELL

# Default file patterns used by Policy

DEFAULT_SENSITIVE_NAMES = [
    ".env",
    ".env.*",
    "*.env",
    ".envrc",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_ecdsa_sk",
    "id_ed25519_sk",
    "*credentials*.json",
    "*service-account*.json",
    "*service_account*.json",
    "auth.json",
    "secrets.json",
    "secrets.yml",
    "secrets.yaml",
    ".secrets",
    ".netrc",
    "_netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".htpasswd",
]

# Path suffixes (glob syntax, matched against the end of a normalised path).
DEFAULT_SENSITIVE_PATHS = [
    ".aws/credentials",
    ".config/gh/hosts.yml",
    ".docker/config.json",
    ".kube/config",
    ".n8n/config",
    ".claude/.credentials.json",
    ".azure/accesstokens.json",
    ".config/gcloud/credentials.db",
    ".config/gcloud/access_tokens.db",
    "proc/*/environ",
]

# Never sensitive: templates that by convention hold no real values.
DEFAULT_ALLOWED_NAMES = [
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.defaults",
    "*.example",
    "*.sample",
    "*.template",
    "*.pub",
]

# Variable references, assignments and safe idioms in command text

_VAR_REF = re.compile(
    r"\$\{env:(?P<a>[A-Za-z_]\w*)\}|\$env:(?P<b>[A-Za-z_]\w*)|\$\{(?P<c>[A-Za-z_]\w*)[^}]*\}"
    r"|\$(?P<d>[A-Za-z_]\w*)|%(?P<e>[A-Za-z_]\w*)%",
    re.IGNORECASE,
)


def var_refs(text: str) -> list[str]:
    names = []
    for match in _VAR_REF.finditer(text):
        start = match.start()
        if text[start : start + 3] == "${#":  # ${#VAR} is only the length
            continue
        names.append(next(g for g in match.groups() if g))
    return names


ASSIGN_WORD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_BASH_ASSIGN = re.compile(r"(?:^|[\s;&|(])([A-Za-z_]\w*)=(?:\"([^\"]*)\"|'([^']*)'|([^\s;&|)]*))")
_PS_ASSIGN = re.compile(r"\$([A-Za-z_]\w*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s;|)]+))")


def collect_assignments(text: str, dialect: str) -> dict[str, str]:
    pattern = _PS_ASSIGN if dialect == POWERSHELL else _BASH_ASSIGN
    found: dict[str, str] = {}
    for match in pattern.finditer(text):
        value = next((g for g in match.groups()[1:] if g is not None), "")
        found[match.group(1).lower() if dialect == POWERSHELL else match.group(1)] = value
    return found


def expand(text: str, assignments: dict[str, str], dialect: str) -> str:
    if not assignments or "$" not in text:
        return text

    def repl(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        key = name.lower() if dialect == POWERSHELL else name
        return assignments.get(key, match.group(0))

    return re.sub(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)", repl, text)


# Safe idioms that list names only. They are replaced by `true` before analysis.
_SAFE_IDIOMS = [
    re.compile(
        r"\b(?:env|printenv)\s*\|\s*cut\s+(?:-d\s*(?:=|'='|\"=\")\s*-f\s*1|-f\s*1\s+-d\s*(?:=|'='|\"=\"))(?![-,\d])"
    ),
    re.compile(r"\b(?:env|printenv)\s*\|\s*sed\s+(?:-e\s+)?(['\"])s/=\.\*//g?\1"),
    re.compile(r"\b(?:env|printenv)\s*\|\s*awk\s+-F\s*(?:=|'='|\"=\")\s*(['\"])\{\s*print \$1;?\s*\}\1"),
    re.compile(r"\bheroku\s+config\s+--json\s*\|\s*jq\s+(?:-r\s+)?(['\"])keys(?:\[\])?\1"),
    re.compile(r"(?i)\(\s*(?:Get-ChildItem|gci|ls|dir)\s+env:\\?\*?\s*\)\s*\.(?:Name|Key)\b"),
    re.compile(
        r"(?i)(?:Get-ChildItem|gci|ls|dir)\s+env:\\?\*?\s*\|\s*(?:Select-Object|select)\s+"
        r"(?:-ExpandProperty\s+|-Expand\s+|-exp\s+|-Property\s+)?(?:Name|Key)\b(?!\s*,)"
    ),
    re.compile(
        r"(?i)(?:Get-ChildItem|gci|ls|dir)\s+env:\\?\*?\s*\|\s*(?:ForEach-Object|foreach|%)\s+"
        r"(?:\{\s*\$_\.(?:Name|Key)\s*\}|Name\b|Key\b)"
    ),
    re.compile(r"(?i)\[(?:System\.)?Environment\]::GetEnvironmentVariables\([^)]*\)\.Keys\b"),
]


def strip_safe_idioms(text: str) -> str:
    for pattern in _SAFE_IDIOMS:
        text = pattern.sub(" true ", text)
    return text


# Program classification

KEYWORDS = {
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "do",
    "while",
    "until",
    "!",
    "{",
    "}",
    "case",
    "esac",
    "function",
    "elseif",
    "try",
    "catch",
    "finally",
    "return",
    "begin",
    "process",
    "end",
}
WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"},
    "doas": {"-u", "-C"},
    "command": set(),
    "builtin": set(),
    "exec": {"-a"},
    "nohup": set(),
    "time": set(),
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "stdbuf": set(),
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "watch": {"-n", "-d", "--interval"},
    "unbuffer": set(),
    "caffeinate": set(),
}
WRAPPERS_WITH_POSITIONAL = {"timeout"}

PS_ALIASES = {
    "gci": "get-childitem",
    "ls": "get-childitem",
    "dir": "get-childitem",
    "gc": "get-content",
    "cat": "get-content",
    "type": "get-content",
    "gi": "get-item",
    "echo": "write-output",
    "write": "write-output",
    "sls": "select-string",
    "iex": "invoke-expression",
    "select": "select-object",
    "%": "foreach-object",
    "foreach": "foreach-object",
    "cpi": "copy-item",
    "copy": "copy-item",
    "mi": "move-item",
    "move": "move-item",
    "ren": "rename-item",
    "ri": "remove-item",
    "del": "remove-item",
    "rm": "remove-item",
    "erase": "remove-item",
    "gp": "get-itemproperty",
}

# Programs that may name a sensitive file without printing its content.
SAFE_WITH_SENSITIVE = {
    "ls",
    "dir",
    "ll",
    "la",
    "stat",
    "file",
    "wc",
    "du",
    "test",
    "[",
    "[[",
    "touch",
    "rm",
    "rmdir",
    "unlink",
    "shred",
    "chmod",
    "chown",
    "chgrp",
    "chattr",
    "mkdir",
    "realpath",
    "readlink",
    "basename",
    "dirname",
    "echo",
    "printf",
    "true",
    "false",
    ":",
    "find",
    "fd",
    "tree",
    "source",
    ".",
    "tee",
    "ssh-keygen",
    "ssh-add",
    "ssh",
    "sha256sum",
    "sha1sum",
    "sha512sum",
    "md5sum",
    "shasum",
    "b2sum",
    "cksum",
    "code",
    "open",
    "xdg-open",
    "start",
    "explorer",
    "notepad",
    "attrib",
    "icacls",
    "where",
    "which",
    "export",
    "unset",
    "trash",
    "gio",
    "test-path",
    "get-item",
    "get-childitem",
    "remove-item",
    "new-item",
    "get-acl",
    "set-acl",
    "get-filehash",
    "write-output",
    "write-host",
    "resolve-path",
    "split-path",
    "join-path",
    "out-null",
    "set-location",
    "push-location",
    "invoke-item",
}
COPY_PROGRAMS = {"cp", "mv", "install", "rsync", "scp", "ditto", "copy-item", "move-item", "rename-item"}
COUNT_SAFE = {"wc", "sha256sum", "sha1sum", "sha512sum", "md5sum", "shasum", "b2sum", "cksum", "true"}
GIT_SAFE = {
    "add",
    "rm",
    "mv",
    "status",
    "check-ignore",
    "ls-files",
    "restore",
    "checkout",
    "commit",
    "reset",
    "update-index",
    "clean",
    "check-attr",
    "switch",
    "init",
    "clone",
    "fetch",
    "pull",
    "push",
}
OUTPUT_PROGRAMS = {
    "echo",
    "printf",
    "print",
    "write-output",
    "write-host",
    "write-information",
    "out-host",
    "out-string",
    "say",
    "cat",
    "tee",
    "head",
    "tail",
    "less",
    "more",
    "base64",
    "xxd",
    "od",
}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "busybox", "fish"}
POWERSHELLS = {"powershell", "pwsh"}
INTERPRETER_FLAGS = {
    "node": {"-e", "--eval", "-p", "--print"},
    "nodejs": {"-e", "--eval", "-p", "--print"},
    "bun": {"-e", "--eval", "-p", "--print"},
    "deno": {"eval"},
    "ruby": {"-e"},
    "perl": {"-e", "-E"},
    "php": {"-r"},
    "lua": {"-e"},
    "osascript": {"-e"},
}
ENV_FILE_FLAGS = {"--env-file", "--env_file", "--envfile"}

ENV_ACCESS = re.compile(
    r"os\.environ|os\.getenv|\bgetenv\b|process\.env|\bENV\b|%ENV|\$ENV\b|\$_ENV|\$_SERVER|Deno\.env|"
    r"Bun\.env|import\.meta\.env|System\.getenv|\$env:\w+|GetEnvironmentVariables?\b|\bENVIRON\b",
)
ENV_KEYS_ONLY = re.compile(
    r"os\.environ\.keys\(\)|(?:sorted|list|set)\(\s*os\.environ\s*\)|Object\.keys\(\s*process\.env\s*\)|"
    r"\bENV\.keys\b|keys\s*\(?\s*%ENV\s*\)?|array_keys\(\s*\$_ENV\s*\)|Deno\.env\.toObject\(\)\)\.keys|"
    r"for\s*\(\s*\w+\s+in\s+ENVIRON\s*\)\s*print\s+\w+\b(?!\s*[,\[])",
)
ENV_NAMED = re.compile(
    r"os\.environ\s*\[\s*['\"](?P<a>\w+)['\"]\s*\]|os\.environ\.get\(\s*['\"](?P<b>\w+)['\"]|"
    r"os\.getenv\(\s*['\"](?P<c>\w+)['\"]|\bgetenv\(\s*['\"](?P<d>\w+)['\"]|process\.env\.(?P<e>\w+)|"
    r"process\.env\s*\[\s*['\"](?P<f>\w+)['\"]\s*\]|\bENV\s*\[\s*['\"](?P<g>\w+)['\"]\s*\]|"
    r"\bENV\.fetch\(\s*['\"](?P<h>\w+)['\"]|\$ENV\{\s*['\"]?(?P<i>\w+)['\"]?\s*\}|\$env:(?P<j>\w+)|"
    r"GetEnvironmentVariable\(\s*['\"](?P<k>\w+)['\"]|System\.getenv\(\s*['\"](?P<l>\w+)['\"]|"
    r"ENVIRON\s*\[\s*\"(?P<m>\w+)\"\s*\]|Deno\.env\.get\(\s*['\"](?P<n>\w+)['\"]",
)
PATH_WORD = re.compile(r"[\w.~/\\:@*?$-]+")
STRING_LITERAL = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\]|\\.)*`")
PS_READ_METHOD = re.compile(
    r"(?i)::(ReadAllText|ReadAllLines|ReadAllBytes|ReadLines|OpenRead|OpenText)\b|StreamReader|FileStream"
)


def prog_name(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    return name
