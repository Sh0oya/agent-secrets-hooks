"""Policy rules: which tool calls would expose secret *values*.

Rule of the product: names are fine, values are not. Every function here
is pure (no I/O) so it can be reused by other agent runtimes.
"""

from __future__ import annotations

import base64
import fnmatch
import re
from dataclasses import dataclass, field

from . import safe_commands as safe
from .programs import (
    ASSIGN_WORD,
    COPY_PROGRAMS,
    COUNT_SAFE,
    DEFAULT_ALLOWED_NAMES,
    DEFAULT_SENSITIVE_NAMES,
    DEFAULT_SENSITIVE_PATHS,
    ENV_ACCESS,
    ENV_FILE_FLAGS,
    ENV_KEYS_ONLY,
    ENV_NAMED,
    GIT_SAFE,
    INTERPRETER_FLAGS,
    KEYWORDS,
    OUTPUT_PROGRAMS,
    PATH_WORD,
    POWERSHELLS,
    PS_ALIASES,
    PS_READ_METHOD,
    SAFE_WITH_SENSITIVE,
    SHELLS,
    STRING_LITERAL,
    WRAPPERS,
    WRAPPERS_WITH_POSITIONAL,
    collect_assignments,
    expand,
    prog_name,
    strip_safe_idioms,
    var_refs,
)
from .shell import BASH, POWERSHELL, Segment, Word, lex


@dataclass
class Policy:
    sensitive_names: list[str] = field(default_factory=lambda: list(DEFAULT_SENSITIVE_NAMES))
    sensitive_paths: list[str] = field(default_factory=lambda: list(DEFAULT_SENSITIVE_PATHS))
    allowed_names: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_NAMES))
    disabled_detectors: set[str] = field(default_factory=set)
    prompt_scan: bool = True
    output_scan: bool = True

    def _samples(self) -> list[str]:
        samples = [".env", ".env.local", ".env.production", ".envrc", "credentials.json", "id_rsa"]
        for pat in self.sensitive_names:
            samples.append(pat.replace("*", "x").replace("?", "x"))
        return samples

    def is_sensitive_path(self, raw: str) -> bool:
        if not raw:
            return False
        path = raw.strip().strip("\"'").replace("\\", "/")
        while len(path) > 1 and path.endswith("/"):
            path = path[:-1]
        low = path.lower()
        base = low.rsplit("/", 1)[-1]
        if not base or base in (".", ".."):
            return False
        if any(ch in low for ch in "*?["):
            return self._glob_may_match(low)
        if any(fnmatch.fnmatchcase(base, pat) for pat in self.allowed_names):
            return False
        if any(fnmatch.fnmatchcase(base, pat.lower()) for pat in self.sensitive_names):
            return True
        for pat in self.sensitive_paths:
            pat = pat.lower()
            if fnmatch.fnmatchcase(low, pat) or fnmatch.fnmatchcase(low, "*/" + pat):
                return True
        return False

    def _glob_may_match(self, low: str) -> bool:
        base = low.rsplit("/", 1)[-1]
        if any(ch in base for ch in "*?["):
            for sample in self._samples():
                if fnmatch.fnmatchcase(sample, base) and not any(
                    fnmatch.fnmatchcase(sample, pat) for pat in self.allowed_names
                ):
                    return True
        parts = low.split("/")
        for pat in self.sensitive_paths:
            depth = pat.count("/") + 1
            sample = pat.lower().replace("*", "self")
            suffix = "/".join(parts[-depth:])
            if fnmatch.fnmatchcase(sample, suffix):
                return True
        if not any(ch in base for ch in "*?["):
            return self.is_sensitive_path(base)
        return False


@dataclass(frozen=True)
class Finding:
    rule: str
    message: str
    alternative: str = ""


_SECRET_NAME = re.compile(
    r"(?i)(secret|token|passw|passphrase|_pwd$|^pwd_|api_?key|apikey|private|credential|auth|cookie|"
    r"signing|signature|salt|dsn$|database_url|db_url|conn(ection)?_?str|_key$|^key$|access_?key|webhook)"
)
_NOT_SECRET_NAMES = {"PWD", "OLDPWD", "PATH", "HOME", "USER", "SHELL", "TERM", "LANG", "TMPDIR", "TEMP", "TMP"}


def is_secret_name(name: str) -> bool:
    if not name or name.upper() in _NOT_SECRET_NAMES:
        return False
    return bool(_SECRET_NAME.search(name))


class _Analyzer:
    def __init__(self, policy: Policy, dialect: str, depth: int = 0) -> None:
        self.policy = policy
        self.dialect = dialect
        self.depth = depth
        self.findings: list[Finding] = []
        self.assignments: dict[str, str] = {}

    @property
    def ps(self) -> bool:
        return self.dialect == POWERSHELL

    def add(self, rule: str, message: str, alternative: str = "") -> None:
        finding = Finding(rule, message, alternative)
        if finding not in self.findings:
            self.findings.append(finding)

    def sub(self, text: str, dialect: str | None = None) -> None:
        if self.depth >= 6:
            return
        child = _Analyzer(self.policy, dialect or self.dialect, self.depth + 1)
        child.run(text)
        for finding in child.findings:
            if finding not in self.findings:
                self.findings.append(finding)

    # Text-level checks
    def mentions_sensitive(self, text: str, code: bool = False) -> str | None:
        """Return the first sensitive path mentioned in a piece of text.

        For interpreter code, only string literals and slash-separated paths
        count, so attribute access such as ``config.env`` is not a file.
        """
        text = expand(text, self.assignments, self.dialect)
        if code:
            pieces = [m.group(0)[1:-1] for m in STRING_LITERAL.finditer(text)]
            pieces += [m.group(0) for m in PATH_WORD.finditer(text) if "/" in m.group(0) or "\\" in m.group(0)]
        else:
            pieces = [text]
        for piece in pieces:
            for match in PATH_WORD.finditer(piece):
                token = match.group(0).rstrip(",;:")
                if self.policy.is_sensitive_path(token):
                    return token
        return None

    def check_code(self, code: str, origin: str) -> None:
        """Inline interpreter code (python -c, node -e, ...)."""
        target = self.mentions_sensitive(code, code=True)
        if target:
            self.add(
                "inline-code-reads-file",
                f"{origin} code refers to `{target}`, which may hold secret values",
                safe.file_hint(target),
            )
        named = [next(g for g in m.groups() if g) for m in ENV_NAMED.finditer(code)]
        for name in named:
            if is_secret_name(name):
                self.add(
                    "inline-code-reads-env",
                    f"{origin} code reads the value of `{name}`",
                    safe.presence_hint(name, self.dialect),
                )
        remainder = ENV_KEYS_ONLY.sub(" ", code)
        remainder = ENV_NAMED.sub(" ", remainder)
        if ENV_ACCESS.search(remainder):
            self.add(
                "inline-code-dumps-env",
                f"{origin} code reads the environment, which would expose values",
                safe.env_names_hint(self.dialect),
            )

    def word_sensitive(self, word: Word) -> str | None:
        text = expand(word.text, self.assignments, self.dialect)
        candidates = [text]
        if text.startswith("@"):
            candidates.append(text[1:])
        if "=" in text:
            candidates.append(text.split("=", 1)[1])
        if ":" in text:
            candidates.append(text.rsplit(":", 1)[1])
        for candidate in candidates:
            if self.policy.is_sensitive_path(candidate):
                return candidate
        for inner in word.nested:
            hit = self.mentions_sensitive(inner)
            if hit:
                return hit
        return None

    def run(self, text: str) -> None:
        if not text or not text.strip():
            return
        text = strip_safe_idioms(text)
        self.assignments.update(collect_assignments(text, self.dialect))
        script = lex(text, self.dialect)
        upstream = False
        previous_op = ""
        for seg in script.segments:
            if previous_op != "|":
                upstream = False
            mentions = self.segment(seg, upstream)
            upstream = upstream or mentions
            previous_op = seg.op
        for inner in script.nested:
            self.sub(inner)

    def segment(self, seg: Segment, upstream_sensitive: bool) -> bool:
        """Analyse one simple command. Return True when it names a sensitive file."""
        rest = seg.words[self._command_start(seg.words) :]
        mentions = self._check_redirects(seg, rest)
        if not rest:
            return mentions

        prog_word = rest[0]
        prog = prog_name(prog_word.text)
        if self.ps:
            prog = PS_ALIASES.get(prog, prog)
        arg_texts = [w.text for w in rest[1:]]

        if prog_word.text.startswith(("$", "%")):
            # PowerShell assignment: `$x = <expression>` -> analyse the expression.
            if len(rest) > 1 and rest[1].text in ("=", "+=", "-=", ".="):
                if len(rest) > 2:
                    return self.segment(Segment(rest[2:], seg.redirects, seg.stdin_text, seg.op), upstream_sensitive)
                return mentions
            self._check_bare_variable(prog_word)

        if prog == "env":
            return self._env(rest, seg, upstream_sensitive) or mentions
        if prog == "xargs":
            return self._xargs(rest, seg, upstream_sensitive) or mentions

        self._env_dumps(prog, arg_texts)
        self._value_commands(prog, [w.text for w in rest])
        self._inline_code(prog, arg_texts, seg)
        self._powershell(prog, rest)
        self._check_output(prog, rest[1:], seg)
        return self._check_file_args(prog, rest) or mentions

    def _command_start(self, words: list[Word]) -> int:
        """Index of the program word, past assignments, keywords and wrappers such as sudo."""
        i = 0
        while i < len(words):
            word = words[i]
            low = word.text.lower()
            assignment = not self.ps and ASSIGN_WORD.match(word.text)
            if (assignment or low in KEYWORDS) and not word.quoted:
                i += 1
            elif low in WRAPPERS:
                takes_value = WRAPPERS[low]
                i += 1
                while i < len(words) and words[i].text.startswith("-"):
                    i += 2 if words[i].text in takes_value else 1
                if low in WRAPPERS_WITH_POSITIONAL and i < len(words):
                    i += 1
            else:
                break
        return i

    def _check_redirects(self, seg: Segment, rest: list[Word]) -> bool:
        """`< .env` reads the file; `> .env` only writes it. Return True when a sensitive file is read."""
        mentions = False
        for op, target in seg.redirects:
            if op in ("<", "<>") and self.word_sensitive(target):
                mentions = True
                prog = prog_name(rest[0].text) if rest else ""
                if prog not in COUNT_SAFE:
                    hit = self.word_sensitive(target) or target.text
                    self.add("redirect-reads-file", f"input redirection reads `{hit}`", safe.file_hint(hit))
        return mentions

    def _check_bare_variable(self, prog_word: Word) -> None:
        """A bare `$TOKEN` prints the value (PowerShell) or an error that contains it (Bash)."""
        for name in var_refs(prog_word.text):
            if is_secret_name(name):
                self.add(
                    "prints-secret-variable",
                    f"evaluating `{prog_word.text}` prints the value of `{name}`",
                    safe.presence_hint(name, self.dialect),
                )

    def _check_output(self, prog: str, args: list[Word], seg: Segment) -> None:
        """Printing a secret-looking variable with echo, cat, Write-Output and the like."""
        if prog not in OUTPUT_PROGRAMS:
            return
        sources = [w.raw or w.text for w in args]
        if seg.stdin_text:
            sources.append(seg.stdin_text)
        for source in sources:
            for name in var_refs(source):
                if is_secret_name(name):
                    self.add(
                        "prints-secret-variable",
                        f"`{prog}` would print the value of `{name}`",
                        safe.presence_hint(name, self.dialect),
                    )

    def _check_file_args(self, prog: str, rest: list[Word]) -> bool:
        """Flag sensitive files among the arguments. Return True when one is named."""
        args = rest[1:]
        sensitive: list[str] = []
        skip_next = False
        for word in args:
            if skip_next:
                skip_next = False
                continue
            low = word.text.lower()
            if low in ENV_FILE_FLAGS:
                skip_next = True
                continue
            if any(low.startswith(flag + "=") for flag in ENV_FILE_FLAGS):
                continue
            hit = self.word_sensitive(word)
            if hit:
                sensitive.append(hit)
            self._check_dotnet_read(word)
        self._check_dotnet_read(rest[0])
        if sensitive and not safe.is_names_command([w.text for w in rest]):
            self._sensitive_files(prog, args, sensitive)
        return bool(sensitive)

    def _check_dotnet_read(self, word: Word) -> None:
        """PowerShell .NET calls such as `[IO.File]::ReadAllText('.env')`."""
        if not (self.ps and word.calls and PS_READ_METHOD.search(word.text)):
            return
        for call in word.calls:
            target = self.mentions_sensitive(call)
            if target:
                self.add("dotnet-reads-file", f"`{word.text}` reads `{target}`", safe.file_hint(target))

    # Rule groups
    def _env(self, rest: list[Word], seg: Segment, upstream: bool) -> bool:
        i = 1
        with_value = {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}
        while i < len(rest):
            text = rest[i].text
            if text == "--":
                i += 1
                break
            if text.startswith("-"):
                if text in ("-S", "--split-string") and i + 1 < len(rest):
                    self.sub(rest[i + 1].text)
                    return False
                i += 2 if text in with_value else 1
                continue
            if ASSIGN_WORD.match(text):
                i += 1
                continue
            break
        if i >= len(rest):
            self.add(
                "env-dump",
                "`env` without a command prints every environment value",
                safe.env_names_hint(self.dialect),
            )
            return False
        return self.segment(Segment(rest[i:], seg.redirects, seg.stdin_text, seg.op), upstream)

    def _xargs(self, rest: list[Word], seg: Segment, upstream: bool) -> bool:
        i = 1
        with_value = {"-n", "-I", "-P", "-d", "-L", "-E", "-s", "-a", "--arg-file", "--max-args", "--delimiter"}
        while i < len(rest) and rest[i].text.startswith("-"):
            if rest[i].text in ("-a", "--arg-file") and i + 1 < len(rest):
                hit = self.word_sensitive(rest[i + 1])
                if hit:
                    self.add("xargs-reads-file", f"`xargs -a` reads `{hit}`", safe.file_hint(hit))
            i += 2 if rest[i].text in with_value else 1
        inner = rest[i:]
        if not inner:
            return False
        prog = prog_name(inner[0].text)
        if upstream and prog not in SAFE_WITH_SENSITIVE:
            self.add(
                "pipeline-reads-file",
                f"`xargs {prog}` receives a sensitive file name from the pipeline and would read it",
                "list the files with `ls` or `find -name` without passing them to a reader",
            )
        return self.segment(Segment(inner, seg.redirects, seg.stdin_text, seg.op), upstream)

    def _env_dumps(self, prog: str, arg_texts: list[str]) -> None:
        hint = safe.env_names_hint(self.dialect)
        if prog == "printenv":
            if arg_texts:
                self.add(
                    "printenv-value",
                    f"`printenv {' '.join(arg_texts)}` prints the value",
                    f"{hint}    (to test one variable: {safe.presence_hint(arg_texts[0], self.dialect)})",
                )
            else:
                self.add("env-dump", "`printenv` prints every environment value", hint)
        elif prog == "export" and (not arg_texts or all(t == "-p" for t in arg_texts)):
            self.add("env-dump", "`export -p` prints every exported value", hint)
        elif prog in ("declare", "typeset", "local", "readonly") and not self.ps:
            options = "".join(t[1:] for t in arg_texts if t.startswith("-"))
            names = [t for t in arg_texts if not t.startswith("-")]
            if (not arg_texts and prog in ("declare", "typeset")) or ("p" in options and not names):
                self.add("env-dump", f"`{prog} {' '.join(arg_texts)}` prints variable values", hint)
            elif "p" in options and any(is_secret_name(n) for n in names):
                self.add("prints-secret-variable", f"`{prog} -p` prints the value of {', '.join(names)}", hint)
        elif prog == "set" and not arg_texts and not self.ps:
            self.add("env-dump", "`set` without arguments prints every variable value", hint)
        elif prog == "ps" and arg_texts and not arg_texts[0].startswith("-") and "e" in arg_texts[0]:
            self.add("env-dump", "`ps e` shows the environment of each process", "ps aux")
        elif prog == "jq":
            filters = " ".join(arg_texts)
            if re.search(r"(?<![\w.])(env|\$ENV)(?![\w])", filters) and not re.search(
                r"(env|\$ENV)\s*\|\s*keys", filters
            ):
                self.add(
                    "env-dump", "the jq filter reads `env`, which holds every environment value", "jq -n 'env | keys'"
                )

    def _value_commands(self, prog: str, all_texts: list[str]) -> None:
        normalized = " ".join([prog] + [t for t in all_texts[1:]]).lower()
        for rule, pattern, message, alternative in safe.VALUE_COMMANDS:
            if pattern.search(normalized):
                self.add(rule, message, alternative)

    def _inline_code(self, prog: str, arg_texts: list[str], seg: Segment) -> None:
        """Code passed to a shell or an interpreter on the command line or on stdin."""
        if prog in SHELLS:
            self._shell_code(arg_texts, seg)
        elif prog in POWERSHELLS:
            self._powershell_code(arg_texts, seg)
        elif prog == "cmd":
            for idx, text in enumerate(arg_texts):
                if text.lower() in ("/c", "/k", "/r"):
                    self.sub(" ".join(arg_texts[idx + 1 :]), POWERSHELL)
                    break
        elif prog == "invoke-expression":
            if arg_texts:
                self.sub(" ".join(t for t in arg_texts if t.lower() != "-command"), POWERSHELL)
        elif prog == "ssh":
            self._ssh_code(arg_texts)
        elif re.fullmatch(r"(python|pypy)[\d.]*|py", prog):
            self._python_code(arg_texts, seg)
        elif prog in ("awk", "gawk", "mawk", "nawk"):
            program = next((t for t in arg_texts if not t.startswith("-")), "")
            self.check_code(program, "awk")
        elif prog in INTERPRETER_FLAGS:
            self._interpreter_code(prog, arg_texts, seg)

    def _shell_code(self, arg_texts: list[str], seg: Segment) -> None:
        for idx, text in enumerate(arg_texts):
            if text.startswith("-") and not text.startswith("--") and "c" in text[1:] and idx + 1 < len(arg_texts):
                self.sub(arg_texts[idx + 1], BASH)
                return
        if seg.stdin_text is not None:
            self.sub(seg.stdin_text, BASH)

    def _powershell_code(self, arg_texts: list[str], seg: Segment) -> None:
        for idx, text in enumerate(arg_texts):
            low = text.lower()
            if low in ("-encodedcommand", "-enc", "-ec", "-e") and idx + 1 < len(arg_texts):
                try:
                    decoded = base64.b64decode(arg_texts[idx + 1]).decode("utf-16-le", errors="replace")
                except (ValueError, TypeError):
                    decoded = ""
                self.sub(decoded, POWERSHELL)
                return
            if low in ("-command", "-c"):
                self.sub(" ".join(arg_texts[idx + 1 :]), POWERSHELL)
                return
            if low in ("-file", "-f"):
                return
        positional = [t for t in arg_texts if not t.startswith("-")]
        if positional:
            self.sub(" ".join(positional), POWERSHELL)
        if seg.stdin_text is not None:
            self.sub(seg.stdin_text, POWERSHELL)

    def _ssh_code(self, arg_texts: list[str]) -> None:
        """`ssh host cmd ...` runs cmd in the remote shell."""
        with_value = set("bcDEeFIiJLlmOoPpQRSWw")
        i = 0
        while i < len(arg_texts) and arg_texts[i].startswith("-"):
            flag = arg_texts[i]
            i += 2 if len(flag) == 2 and flag[1] in with_value else 1
        if i + 1 < len(arg_texts):
            self.sub(" ".join(arg_texts[i + 1 :]), BASH)

    def _python_code(self, arg_texts: list[str], seg: Segment) -> None:
        for idx, text in enumerate(arg_texts):
            if text == "-c" and idx + 1 < len(arg_texts):
                self.check_code(arg_texts[idx + 1], "Python")
                return
            if text == "-m":
                break
        if seg.stdin_text is not None and not any(t.endswith(".py") for t in arg_texts):
            self.check_code(seg.stdin_text, "Python")

    def _interpreter_code(self, prog: str, arg_texts: list[str], seg: Segment) -> None:
        """node -e, ruby -e, perl -ne and the other interpreters listed in INTERPRETER_FLAGS."""
        flags = INTERPRETER_FLAGS[prog]
        for idx, text in enumerate(arg_texts):
            is_flag = text in flags or (prog == "perl" and re.fullmatch(r"-[a-zA-Z]*[eE]", text or ""))
            if is_flag and idx + 1 < len(arg_texts):
                self.check_code(arg_texts[idx + 1], prog.capitalize())
                return
        if seg.stdin_text is not None:
            self.check_code(seg.stdin_text, prog.capitalize())

    def _powershell(self, prog: str, rest: list[Word]) -> None:
        hint = safe.ENV_NAMES_POWERSHELL
        texts = [w.text for w in rest]
        lowered = [t.lower() for t in texts]
        provider_readers = {
            "get-childitem",
            "get-item",
            "get-content",
            "get-itemproperty",
            "select-object",
            "get-itempropertyvalue",
            "format-table",
            "format-list",
        }
        if prog in provider_readers:
            for low in lowered[1:]:
                path = low.split("=", 1)[-1]
                if not path.startswith("env:"):
                    continue
                name = path[4:].lstrip("\\/")
                if name in ("", "*"):
                    if prog == "get-childitem" and "-name" in lowered:
                        continue
                    self.add("env-dump", f"`{texts[0]} env:` lists every environment value", hint)
                elif prog != "get-childitem" or "-name" not in lowered:
                    self.add(
                        "prints-secret-variable" if is_secret_name(name) else "env-value",
                        f"`{texts[0]} env:{name}` prints the value",
                        f"Test-Path env:{name}",
                    )
        for word in rest:
            raw = word.raw or word.text
            if re.search(r"(?i)GetEnvironmentVariables\s*\(", raw):
                self.add("env-dump", "`[Environment]::GetEnvironmentVariables()` returns every value", hint)
            for match in re.finditer(r"(?i)GetEnvironmentVariable\s*\(\s*(['\"]?)([^'\",)]*)\1", raw):
                name = match.group(2)
                if not match.group(1) or is_secret_name(name):
                    self.add(
                        "prints-secret-variable",
                        f"`GetEnvironmentVariable({name})` returns a secret value",
                        f"Test-Path env:{name}" if match.group(1) else hint,
                    )

    def _sensitive_files(self, prog: str, args: list[Word], sensitive: list[str]) -> None:
        target = sensitive[0]
        hint = safe.file_hint(target)
        if prog in COPY_PROGRAMS:
            positional = [w for w in args if not w.text.startswith("-")]
            if len(positional) >= 2:
                destination = positional[-1]
                sources = positional[:-1]
                src_hits = [self.word_sensitive(w) for w in sources]
                if any(src_hits) and not self.word_sensitive(destination):
                    hit = next(h for h in src_hits if h)
                    self.add(
                        "copies-sensitive-file",
                        f"`{prog}` copies `{hit}` to a path that is not protected, where it could be read",
                        "keep secret files where they are; copy the template (for example .env.example) instead",
                    )
            return
        if prog == "git":
            sub = next((w.text for w in args if not w.text.startswith("-")), "")
            if sub in GIT_SAFE:
                return
            self.add("git-prints-file", f"`git {sub}` would print the content of `{target}`", hint)
            return
        if prog == "find":
            texts = [w.text for w in args]
            for idx, text in enumerate(texts):
                if text in ("-exec", "-execdir", "-ok", "-okdir") and idx + 1 < len(texts):
                    inner = prog_name(texts[idx + 1])
                    if inner not in SAFE_WITH_SENSITIVE:
                        self.add(
                            "find-exec-reads-file",
                            f"`find ... {text} {inner}` would read `{target}`",
                            "drop -exec to only list the matching paths",
                        )
            return
        if prog == "openssl":
            texts = [w.text for w in args]
            if texts[:1] == ["x509"] and "-noout" in texts:
                return
        if prog in SAFE_WITH_SENSITIVE:
            return
        self.add("reads-sensitive-file", f"`{prog}` would print the content of `{target}`", hint)


# Public API


def analyze_command(command: str, dialect: str = BASH, policy: Policy | None = None) -> list[Finding]:
    analyzer = _Analyzer(policy or Policy(), dialect)
    analyzer.run(command)
    return analyzer.findings


def analyze_read(file_path: str, policy: Policy | None = None) -> list[Finding]:
    policy = policy or Policy()
    if policy.is_sensitive_path(file_path):
        return [
            Finding(
                "reads-sensitive-file",
                f"Read would load the content of `{file_path}`, which may hold secret values",
                safe.file_hint(file_path),
            )
        ]
    return []


def analyze_grep(tool_input: dict, policy: Policy | None = None) -> list[Finding]:
    policy = policy or Policy()
    mode = str(tool_input.get("output_mode") or "files_with_matches")
    if mode != "content":
        return []  # file names or counts only
    for key in ("path", "glob"):
        value = tool_input.get(key)
        if isinstance(value, str) and value and policy.is_sensitive_path(value):
            return [
                Finding(
                    "grep-prints-file",
                    f"Grep in content mode would print lines of `{value}`, which may hold secret values",
                    f'use output_mode "files_with_matches" to see which files match, or {safe.file_hint(value)}',
                )
            ]
    return []


def analyze_tool_call(tool_name: str, tool_input: dict, policy: Policy | None = None) -> list[Finding]:
    policy = policy or Policy()
    if not isinstance(tool_input, dict):
        return []
    if tool_name in ("Bash", "PowerShell"):
        command = tool_input.get("command")
        if not isinstance(command, str):
            return []
        return analyze_command(command, POWERSHELL if tool_name == "PowerShell" else BASH, policy)
    if tool_name == "Read":
        path = tool_input.get("file_path")
        return analyze_read(path, policy) if isinstance(path, str) else []
    if tool_name == "Grep":
        return analyze_grep(tool_input, policy)
    return []
