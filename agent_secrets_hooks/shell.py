"""A small, forgiving lexer for Bash-like and PowerShell command lines.

This is not a full shell parser. It splits a command line into simple
commands ("segments") and words well enough to apply a policy, it records
nested commands (``$(...)``, backticks, ``<(...)``) so they can be analysed
too, and it never raises on malformed input.
"""

from __future__ import annotations

from dataclasses import dataclass, field

BASH = "bash"
POWERSHELL = "powershell"

# Longest first, so that "<<<" is not read as "<<" followed by "<".
_REDIRECT_OPERATORS = ("<<<", "<<-", "<<", "<&", "<>", ">>", ">&", ">|")


@dataclass
class Word:
    text: str
    raw: str = ""
    nested: list[str] = field(default_factory=list)  # command substitutions inside this word
    calls: list[str] = field(default_factory=list)  # PowerShell method-call arguments
    quoted: bool = False


@dataclass
class Segment:
    words: list[Word] = field(default_factory=list)
    redirects: list[tuple[str, Word]] = field(default_factory=list)
    stdin_text: str | None = None  # heredoc body or here-string
    op: str = ""  # operator that ends this segment: "|", "&&", "||", ";", "&", ...


@dataclass
class Script:
    segments: list[Segment]
    nested: list[str]
    dialect: str


def lex(text: str, dialect: str = BASH) -> Script:
    return _Lexer(text, dialect).run()


class _Lexer:
    def __init__(self, text: str, dialect: str) -> None:
        self.s = text
        self.n = len(text)
        self.i = 0
        self.ps = dialect == POWERSHELL
        self.dialect = dialect
        self.segments: list[Segment] = []
        self.nested: list[str] = []
        self.seg = Segment()
        self.pending_redirect: str | None = None
        self.pending_heredocs: list[tuple[str, bool, Segment]] = []
        self._reset_word()

    # Word and segment bookkeeping
    def _reset_word(self) -> None:
        self.buf: list[str] = []
        self.raw: list[str] = []
        self.wnested: list[str] = []
        self.wcalls: list[str] = []
        self.quoted = False
        self.in_word = False

    def _add(self, text: str, raw: str) -> None:
        self.buf.append(text)
        self.raw.append(raw)
        self.in_word = True

    def _take(self, end: int) -> None:
        """Add s[i:end + 1] to the current word verbatim and move past it."""
        chunk = self.s[self.i : end + 1]
        self._add(chunk, chunk)
        self.i = end + 1

    def _take_nested(self, inner_start: int, end: int) -> None:
        """Like _take, and record s[inner_start:end] as a nested command."""
        inner = self.s[inner_start:end]
        self.nested.append(inner)
        self.wnested.append(inner)
        self._take(end)

    def _end_word(self) -> None:
        if not self.in_word:
            return
        word = Word("".join(self.buf), "".join(self.raw), self.wnested, self.wcalls, self.quoted)
        self._reset_word()
        if self.pending_redirect is not None:
            op = self.pending_redirect
            self.pending_redirect = None
            self.seg.redirects.append((op, word))
            if op in ("<<", "<<-"):
                self.pending_heredocs.append((word.text, op == "<<-", self.seg))
            elif op == "<<<":
                self.seg.stdin_text = word.text
        else:
            self.seg.words.append(word)

    def _end_segment(self, op: str) -> None:
        self._end_word()
        self.pending_redirect = None
        if self.seg.words or self.seg.redirects or self.seg.stdin_text is not None:
            self.seg.op = op
            self.segments.append(self.seg)
        self.seg = Segment()

    def _close(self, op: str, width: int) -> None:
        """End the segment with operator op, which is width characters long."""
        self._end_segment(op)
        self.i += width

    # Scanning helpers
    def _is_escape(self, c: str) -> bool:
        return c == "`" if self.ps else c == "\\"

    def _skip_single(self, i: int) -> int:
        """Return the index of the quote closing the single-quoted string at i."""
        j = i + 1
        while j < self.n:
            if self.s[j] == "'":
                if self.ps and j + 1 < self.n and self.s[j + 1] == "'":
                    j += 2
                    continue
                return j
            j += 1
        return self.n

    def _skip_double(self, i: int, collect: list[str] | None = None) -> int:
        """Return the index of the quote closing the double-quoted string at i."""
        j = i + 1
        while j < self.n:
            c = self.s[j]
            if self._is_escape(c):
                j += 2
                continue
            if c == '"':
                if self.ps and j + 1 < self.n and self.s[j + 1] == '"':
                    j += 2
                    continue
                return j
            if c == "$" and j + 1 < self.n and self.s[j + 1] == "(":
                end = self._match_paren(j + 1)
                if collect is not None:
                    collect.append(self.s[j + 2 : end])
                j = end + 1
                continue
            if c == "`" and not self.ps:
                end = self._find_backtick(j)
                if collect is not None:
                    collect.append(self.s[j + 1 : end])
                j = end + 1
                continue
            j += 1
        return self.n

    def _find_backtick(self, i: int) -> int:
        j = i + 1
        while j < self.n:
            if self.s[j] == "\\":
                j += 2
                continue
            if self.s[j] == "`":
                return j
            j += 1
        return self.n

    def _match_paren(self, start: int) -> int:
        """start points at '('. Return the index of the matching ')' (or n)."""
        depth = 0
        i = start
        while i < self.n:
            c = self.s[i]
            if self._is_escape(c):
                i += 2
                continue
            if c == "'":
                i = self._skip_single(i) + 1
                continue
            if c == '"':
                i = self._skip_double(i) + 1
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i
            i += 1
        return self.n

    def _match_brace(self, start: int) -> int:
        depth = 0
        i = start
        while i < self.n:
            c = self.s[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i
            i += 1
        return self.n

    def _unescape_double(self, inner: str) -> str:
        out: list[str] = []
        k = 0
        while k < len(inner):
            c = inner[k]
            if not self.ps and c == "\\" and k + 1 < len(inner) and inner[k + 1] in '"\\$`\n':
                out.append(inner[k + 1])
                k += 2
                continue
            if self.ps and c == "`" and k + 1 < len(inner):
                out.append(inner[k + 1])
                k += 2
                continue
            if self.ps and c == '"' and k + 1 < len(inner) and inner[k + 1] == '"':
                out.append('"')
                k += 2
                continue
            out.append(c)
            k += 1
        return "".join(out)

    def _read_heredocs(self) -> None:
        while self.pending_heredocs:
            delim, strip_tabs, seg = self.pending_heredocs.pop(0)
            lines: list[str] = []
            while self.i < self.n:
                end = self.s.find("\n", self.i)
                if end == -1:
                    end = self.n
                line = self.s[self.i : end]
                self.i = end + 1
                check = line.rstrip("\r")
                if strip_tabs:
                    check = check.lstrip("\t")
                if check == delim:
                    break
                lines.append(line)
            seg.stdin_text = "\n".join(lines)

    @staticmethod
    def _plain_paren_end(text: str, start: int) -> int:
        """text[start] is '('. Return the index of the matching ')' ignoring quotes (or len(text))."""
        depth, m = 0, start
        while m < len(text):
            if text[m] == "(":
                depth += 1
            elif text[m] == ")":
                depth -= 1
                if depth == 0:
                    break
            m += 1
        return m

    def run(self) -> Script:
        # Order matters: quoting wins over expansions, which win over layout and operators.
        scanners = (self._scan_quoting, self._scan_expansion, self._scan_layout, self._scan_operator)
        while self.i < self.n:
            c = self.s[self.i]
            nxt = self.s[self.i + 1] if self.i + 1 < self.n else ""
            if not any(scan(c, nxt) for scan in scanners):
                self._add(c, c)
                self.i += 1
        self._end_segment("")
        return Script(self.segments, self.nested, self.dialect)

    # Character handlers for run(): each returns False, consuming nothing, when it does not handle c.
    def _scan_quoting(self, c: str, nxt: str) -> bool:
        if self._is_escape(c):
            self._escape(c, nxt)
        elif c == "`" and not self.ps:
            end = self._find_backtick(self.i)
            self._take_nested(self.i + 1, end)
        elif self.ps and c == "@" and nxt in ("'", '"') and not self.in_word:
            self._here_string(nxt)
        elif c == "'":
            self._single_quoted()
        elif c == '"':
            self._double_quoted()
        else:
            return False
        return True

    def _escape(self, c: str, nxt: str) -> None:
        """An escaped character, or a line continuation that joins two lines."""
        if nxt == "\n":
            self.i += 2
        elif nxt == "\r" and self.s[self.i + 2 : self.i + 3] == "\n":
            self.i += 3
        elif nxt:
            self._add(nxt, self.s[self.i : self.i + 2])
            self.i += 2
        else:
            self._add(c, c)
            self.i += 1

    def _here_string(self, quote: str) -> None:
        """PowerShell here-strings @" ... "@ and @' ... '@."""
        end = self.s.find("\n" + quote + "@", self.i + 2)
        end = self.n if end == -1 else end
        body = self.s[self.i + 2 : end]
        if quote == '"':
            self._here_string_substitutions(body)
        self._add(body.lstrip("\r\n"), self.s[self.i : end + 3])
        self.quoted = True
        self.i = end + 3

    def _here_string_substitutions(self, body: str) -> None:
        k = 0
        while True:
            k = body.find("$(", k)
            if k == -1:
                return
            m = self._plain_paren_end(body, k + 1)
            inner = body[k + 2 : m]
            self.nested.append(inner)
            self.wnested.append(inner)
            k = m

    def _single_quoted(self) -> None:
        end = self._skip_single(self.i)
        inner = self.s[self.i + 1 : end]
        if self.ps:
            inner = inner.replace("''", "'")
        self._add(inner, self.s[self.i : end + 1])
        self.quoted = True
        self.i = end + 1

    def _double_quoted(self) -> None:
        found: list[str] = []
        end = self._skip_double(self.i, found)
        self.nested.extend(found)
        self.wnested.extend(found)
        self._add(self._unescape_double(self.s[self.i + 1 : end]), self.s[self.i : end + 1])
        self.quoted = True
        self.i = end + 1

    def _scan_expansion(self, c: str, nxt: str) -> bool:
        if (c == "$" or (self.ps and c == "@")) and nxt == "(":
            end = self._match_paren(self.i + 1)
            if not self.ps and self.s.startswith("$((", self.i):
                self._take(end)  # arithmetic expansion runs no command
            else:
                self._take_nested(self.i + 2, end)
        elif c == "$" and nxt == "{":
            self._take(self._match_brace(self.i + 1))
        elif not self.ps and c in "<>" and nxt == "(":
            # Bash process substitution <( ... ) and >( ... )
            self._take_nested(self.i + 2, self._match_paren(self.i + 1))
        else:
            return False
        return True

    def _scan_layout(self, c: str, nxt: str) -> bool:
        """Comments, blanks and newlines."""
        if self.ps and c == "<" and nxt == "#":
            end = self.s.find("#>", self.i + 2)
            self.i = self.n if end == -1 else end + 2
        elif c == "#" and not self.in_word:
            end = self.s.find("\n", self.i)
            self.i = self.n if end == -1 else end
        elif c in " \t\r":
            self._end_word()
            self.i += 1
        elif c == "\n":
            self._end_segment(";")
            self.i += 1
            self._read_heredocs()
        else:
            return False
        return True

    def _scan_operator(self, c: str, nxt: str) -> bool:
        if self.ps and c == "(" and self.in_word:
            # PowerShell method call or indexer directly after a word: Foo(...)
            end = self._match_paren(self.i)
            self.wcalls.append(self.s[self.i + 1 : end])
            self._take(end)
        elif c in "()" or (self.ps and c in "{}"):
            self._close(c, 1)
        elif c == "|" and nxt == "|":
            self._close("||", 2)
        elif c == "|":
            self._close("|", 2 if nxt == "&" and not self.ps else 1)
        elif c == "&":
            self._ampersand(nxt)
        elif c == ";" and nxt == ";" and not self.ps:
            self._close(";;", 2)
        elif c == ";":
            self._close(";", 1)
        elif c in "<>":
            self._redirect(c)
        else:
            return False
        return True

    def _ampersand(self, nxt: str) -> None:
        if nxt == "&":
            self._close("&&", 2)
        elif nxt == ">" and not self.ps:
            self._end_word()
            op = "&>>" if self.s.startswith("&>>", self.i) else "&>"
            self.pending_redirect = op
            self.i += len(op)
        elif self.ps:
            # Call operator: `& "C:\tool.exe" args`
            self._end_word()
            self.i += 1
        else:
            self._close("&", 1)

    def _redirect(self, c: str) -> None:
        current = "".join(self.buf)
        if self.in_word and not self.quoted and (current.isdigit() or (self.ps and current == "*")):
            self._reset_word()  # file-descriptor prefix such as 2> or *>
        else:
            self._end_word()
        op = next((cand for cand in _REDIRECT_OPERATORS if self.s.startswith(cand, self.i)), c)
        self.pending_redirect = op
        self.i += len(op)
