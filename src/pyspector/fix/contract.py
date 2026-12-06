"""Behavioural-contract inference for command strings.

Purpose
    A shell-free rewrite is only safe when the *constant skeleton* of the command can be reproduced
    exactly as an argv list.  This module decides that: it tokenises the skeleton the way ``/bin/sh``
    would, maps every interpolated expression to the word (or affix of a word) it lives in, and refuses
    constructs whose meaning depends on the shell (pipes, redirects, ``&&``/``||``/``;``, globs,
    ``$VAR``, backticks, subshells, brace/tilde expansion, comments, ``VAR=value cmd`` prefixes, shell
    builtins/keywords) or that hand the value to *another* interpreter (``sh -c``, ``ssh host``,
    ``awk``/``sed`` programs, ``find -exec``...), where a whole-argument mapping would not stop
    injection.

Invariants
    * Refuse rather than guess: every doubt raises :class:`ContractRefusal` with a human reason.
    * The own tokeniser is cross-checked against :mod:`shlex` on the same skeleton (placeholders
      replaced by unique alphanumeric tokens); any disagreement is a refusal.
    * The *command word* (first word) is never interpolated: the program to run is a constant.
    * Results are typed (frozen dataclasses); nothing here touches the file system or the CST tree
      except to read it.  Python 3.9 compatible.
"""
from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

import libcst as cst

from pyspector.fix.cstutil import (
    NotStringBuild,
    Part,
    StringBuild,
    StringFormError,
    analyze_string_build,
    dotted_name,
)


class ContractRefusal(Exception):
    """The behavioural contract cannot be reproduced safely; ``reason`` explains why."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# --------------------------------------------------------------------------------------------
# typed results
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Segment:
    """A run inside one shell word: constant text (``kind='lit'``) or an interpolation (``'expr'``)."""

    kind: str
    text: str = ""
    part: Optional[Part] = None
    quoted: bool = False          # inside quotes (or backslash-escaped) in the original command


@dataclass(frozen=True)
class Word:
    segments: Tuple[Segment, ...]

    @property
    def is_literal(self) -> bool:
        return all(s.kind == "lit" for s in self.segments)

    @property
    def literal_text(self) -> str:
        return "".join(s.text for s in self.segments if s.kind == "lit")

    @property
    def is_whole_token(self) -> bool:
        """True when the word consists of exactly one interpolation (no constant text around it)."""
        return len(self.segments) == 1 and self.segments[0].kind == "expr"

    @property
    def starts_with_expr(self) -> bool:
        return bool(self.segments) and self.segments[0].kind == "expr"


@dataclass(frozen=True)
class ShellContract:
    """The argv a shell would build from the skeleton: one :class:`Word` per argument."""

    words: Tuple[Word, ...]

    @property
    def command(self) -> str:
        return self.words[0].literal_text

    @property
    def interpolations(self) -> int:
        return sum(1 for w in self.words for s in w.segments if s.kind == "expr")


@dataclass(frozen=True)
class ArgumentContract:
    """What the dangerous argument of a sink looks like.

    ``kind``: ``'string-built'`` (a recognisable build form), ``'structured'`` (already a list/tuple),
    ``'opaque'`` (a name/call/attribute: its value is not statically reconstructible),
    ``'unsupported'`` (a string build with a part that cannot be reproduced, e.g. ``{x!r}``) or
    ``'constant'`` (a plain literal).
    """

    kind: str
    form: Optional[str] = None
    reason: str = ""


# --------------------------------------------------------------------------------------------
# vocabulary
# --------------------------------------------------------------------------------------------

#: Words that mean something only to a shell (no equivalent program): refuse as the command name.
SHELL_ONLY_COMMANDS = frozenset({
    "cd", "export", "source", ".", "exec", "eval", "set", "unset", "alias", "unalias", "exit", "ulimit",
    "umask", "wait", "read", "trap", "type", "command", "builtin", "if", "then", "else", "elif", "fi",
    "for", "while", "until", "do", "done", "case", "esac", "function", "select", "time", "!", "{", "}",
    "[[", "[", "((", "local", "declare", "typeset", "readonly", "shift", "return", "break", "continue",
    "jobs", "fg", "bg", "hash", "let", "pushd", "popd", "dirs", "getopts",
})
_SHELLS = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash", "mksh", "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh",
})
_INTERPRETERS = frozenset({"perl", "ruby", "node", "nodejs", "php", "lua", "tclsh", "osascript", "deno", "bun"})
_INTERPRETER_RE = re.compile(r"^(python|pypy)[0-9.]*$")
#: Programs whose arguments are programs/scripts themselves: a whole-argument mapping cannot stop injection.
_SCRIPT_LANGUAGES = frozenset({"awk", "gawk", "mawk", "nawk", "sed", "gsed", "ed", "ex"})
#: Programs that forward their arguments to a remote/inner shell.
_FORWARDERS = frozenset({"ssh", "rsh", "rlogin", "su", "runuser", "eval", "watch", "parallel", "expect",
                         "script", "at", "batch"})
_CODE_FLAG = re.compile(r"^(-[A-Za-z]*[ceECrR]|/[ckCK]|-[Cc]ommand|-EncodedCommand|--eval|--command)$")
_EXEC_FLAGS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_UNQUOTED_REFUSED = {
    "|": "a pipe", "&": "'&' (background or '&&')", ";": "a command separator ';'",
    "<": "an input redirect", ">": "an output redirect", "(": "a subshell or grouping",
    ")": "a subshell or grouping", "*": "a glob '*'", "?": "a glob '?'", "[": "a glob/test '['",
    "{": "brace expansion or grouping", "}": "brace expansion or grouping", "`": "a backtick command substitution",
    "$": "a shell variable or substitution '$'", "!": "history/negation '!'",
}


# --------------------------------------------------------------------------------------------
# tokeniser
# --------------------------------------------------------------------------------------------

_Cell = Tuple[str, str, Optional[Part]]   # ("c", char, None) | ("p", "", part)


def _cells(parts: Sequence[Part]) -> List[_Cell]:
    cells: List[_Cell] = []
    for p in parts:
        if p.kind == "lit":
            cells.extend(("c", ch, None) for ch in p.text)
        else:
            cells.append(("p", "", p))
    return cells


class _Builder:
    def __init__(self) -> None:
        self.words: List[Word] = []
        self.segs: List[Segment] = []
        self.in_word = False

    def lit(self, ch: str, quoted: bool) -> None:
        self.in_word = True
        if self.segs and self.segs[-1].kind == "lit" and self.segs[-1].quoted == quoted:
            last = self.segs[-1]
            self.segs[-1] = Segment("lit", last.text + ch, None, quoted)
        else:
            self.segs.append(Segment("lit", ch, None, quoted))

    def expr(self, part: Part, quoted: bool) -> None:
        self.in_word = True
        self.segs.append(Segment("expr", "", part, quoted))

    def touch(self) -> None:
        self.in_word = True

    def end_word(self) -> None:
        if self.in_word:
            self.words.append(Word(tuple(self.segs)))
        self.segs = []
        self.in_word = False


def _tokenise(cells: Sequence[_Cell]) -> List[Word]:
    b = _Builder()
    mode = ""          # "", "'", '"'
    i = 0
    n = len(cells)
    while i < n:
        tag, ch, part = cells[i]
        if tag == "p":
            assert part is not None
            if part.pre_quoted and mode:
                raise ContractRefusal("a shlex.quote() value sits inside quotes (double quoting)")
            b.expr(part, quoted=bool(mode))
            i += 1
            continue
        if mode == "'":
            if ch == "'":
                mode = ""
            else:
                b.lit(ch, True)
            i += 1
            continue
        if mode == '"':
            if ch == '"':
                mode = ""
            elif ch in "$`":
                raise ContractRefusal("%s inside double quotes" % _UNQUOTED_REFUSED[ch])
            elif ch == "\\":
                if i + 1 >= n or cells[i + 1][0] == "p":
                    raise ContractRefusal("a backslash right before an interpolation")
                nxt = cells[i + 1][1]
                if nxt == "\n":
                    raise ContractRefusal("a backslash-newline inside double quotes")
                if nxt in '$`"\\':
                    if nxt in "$`":
                        raise ContractRefusal("an escaped %s inside double quotes" % nxt)
                    b.lit(nxt, True)
                    i += 2
                    continue
                b.lit("\\", True)
            else:
                b.lit(ch, True)
            i += 1
            continue
        # unquoted
        if ch in " \t":
            b.end_word()
        elif ch == "\n":
            raise ContractRefusal("a newline (command separator) in the command")
        elif ch in "\r\x0b\x0c":
            raise ContractRefusal("an unusual whitespace character in the command")
        elif ch == "'":
            mode = "'"
            b.touch()
        elif ch == '"':
            mode = '"'
            b.touch()
        elif ch == "\\":
            if i + 1 >= n:
                raise ContractRefusal("a trailing backslash")
            if cells[i + 1][0] == "p":
                raise ContractRefusal("a backslash right before an interpolation")
            nxt = cells[i + 1][1]
            if nxt == "\n":
                raise ContractRefusal("a backslash-newline continuation")
            b.lit(nxt, True)
            i += 2
            continue
        elif ch in _UNQUOTED_REFUSED:
            raise ContractRefusal("%s in the command" % _UNQUOTED_REFUSED[ch])
        elif ch == "~" and not b.in_word:
            raise ContractRefusal("tilde expansion '~' at the start of a word")
        elif ch == "#" and not b.in_word:
            raise ContractRefusal("a comment '#' at the start of a word")
        else:
            b.lit(ch, False)
        i += 1
    if mode:
        raise ContractRefusal("unbalanced quote in the command")
    b.end_word()
    return b.words


def _shlex_words(parts: Sequence[Part]) -> List[str]:
    """Words as :mod:`shlex` splits the skeleton, with unique placeholder tokens for interpolations
    (normalised back to ``\\0<index>\\0`` markers, the same notation :func:`_render` uses)."""
    literal = "".join(p.text for p in parts if p.kind == "lit")
    nonce = 0
    while ("PYSPH%d" % nonce) in literal:
        nonce += 1
    tokens: Dict[int, str] = {}
    pieces: List[str] = []
    k = 0
    for p in parts:
        if p.kind == "lit":
            pieces.append(p.text)
        else:
            tok = "PYSPH%dX%dZ" % (nonce, k)
            tokens[k] = tok
            pieces.append(tok)
            k += 1
    split = shlex.split("".join(pieces), comments=False, posix=True)
    pattern = re.compile(r"PYSPH%dX(\d+)Z" % nonce)
    return [pattern.sub(lambda m: "\0%s\0" % m.group(1), w) for w in split]


def _render(words: Sequence[Word]) -> List[str]:
    out: List[str] = []
    k = 0
    for w in words:
        pieces: List[str] = []
        for s in w.segments:
            if s.kind == "lit":
                pieces.append(s.text)
            else:
                pieces.append("\0%d\0" % k)
                k += 1
        out.append("".join(pieces))
    return out


def _check_words(words: Sequence[Word]) -> None:
    if not words:
        raise ContractRefusal("the command is empty")
    first = words[0]
    if not first.is_literal:
        raise ContractRefusal("the program to run is interpolated (arbitrary command execution)")
    name = first.literal_text
    if not name:
        raise ContractRefusal("the program name is empty")
    if _ENV_ASSIGN.match(name):
        raise ContractRefusal("a leading VAR=value environment assignment")
    if name in SHELL_ONLY_COMMANDS:
        raise ContractRefusal("%r is a shell builtin/keyword with no program equivalent" % name)
    literals = [w.literal_text for w in words if w.is_literal]
    bases = [posixpath.basename(t.replace("\\", "/")).lower() for t in literals]
    if any(t in _EXEC_FLAGS for t in literals):
        raise ContractRefusal("the command runs another command (%s)" % next(t for t in literals if t in _EXEC_FLAGS))
    for base in bases:
        if base in _SCRIPT_LANGUAGES:
            raise ContractRefusal("%r interprets its arguments as a program; the value would still be code" % base)
        if base in _FORWARDERS:
            raise ContractRefusal("%r forwards its arguments to another shell" % base)
    runs_code = any(b in _SHELLS or b in _INTERPRETERS or _INTERPRETER_RE.match(b) for b in bases)
    if runs_code and any(_CODE_FLAG.match(t) for t in literals):
        raise ContractRefusal("the value would be interpolated into a script passed to a shell/interpreter")


def infer_shell_contract(parts: Sequence[Part]) -> ShellContract:
    """The argv a shell would build from the skeleton ``parts``, or :class:`ContractRefusal`."""
    cells = _cells(parts)
    words = _tokenise(cells)
    try:
        theirs = _shlex_words(parts)
    except ValueError as exc:
        raise ContractRefusal("shlex cannot split the command: %s" % exc)
    if theirs != _render(words):
        raise ContractRefusal("tokenisation is ambiguous (shlex disagrees with the shell word model)")
    _check_words(words)
    return ShellContract(tuple(words))


def contract_from_expression(
    expr: cst.BaseExpression,
    qualify: Optional[object] = None,
) -> Tuple[StringBuild, ShellContract]:
    """Decompose a command expression and infer its shell contract (typed refusals only)."""
    try:
        build = analyze_string_build(expr, qualify)  # type: ignore[arg-type]
    except StringFormError as exc:
        raise ContractRefusal(str(exc))
    if not build.expressions:
        raise ContractRefusal("the command has no interpolated value (nothing to fix)")
    return build, infer_shell_contract(build.parts)


def constant_skeleton(parts: Sequence[Part], marker: str = "{}") -> str:
    """The command text with interpolations replaced by ``marker`` (for display and recipes)."""
    return "".join(p.text if p.kind == "lit" else marker for p in parts)


def classify_argument(expr: cst.BaseExpression) -> ArgumentContract:
    """Scalar-vs-structured classification of a sink argument.

    A ``list``/``tuple`` literal is *structured*: a command already passed as argv cannot be
    shell-injected through the string skeleton.  A recognisable string build is ``string-built``; a
    plain literal is ``constant``; names, calls, attributes... are ``opaque`` (not statically
    reconstructible).
    """
    if isinstance(expr, (cst.List, cst.Tuple)):
        return ArgumentContract("structured", None, "already an argument vector")
    try:
        build = analyze_string_build(expr)
    except NotStringBuild as exc:
        dotted = dotted_name(expr)
        why = str(exc) if dotted is None else "value comes from %r" % dotted
        return ArgumentContract("opaque", None, why)
    except StringFormError as exc:
        return ArgumentContract("unsupported", None, str(exc))
    if not build.expressions:
        return ArgumentContract("constant", build.kind, "no interpolation")
    return ArgumentContract("string-built", build.kind, "")


def is_whole_token(word: Word) -> bool:
    """Whether the interpolation is a whole argument on its own (not an affix like ``--host=``)."""
    return word.is_whole_token
