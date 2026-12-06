"""Stable, line-independent semantic finding identity (ARCHITECTURE section 3.2).

``finding_id`` is ``"pys1-" + sha256(canonical_json(components))[:16]`` where the components are::

    [rule_id, family, rel_path, enclosing_function_qualname, sink_call, argument_selector,
     source_kind, normalised_source_expression, occurrence_index]

Invariants:

* **No line or column numbers** enter the hash, so an ID survives unrelated edits that only move code.
* Every textual component is canonicalised first (path separators, whitespace, comments, quote style,
  call spelling) so cosmetic reformatting does not change the ID either.
* ``occurrence_index`` disambiguates findings whose earlier components are identical inside the same
  function; it is the rank of the finding by source position (line, col) among them, so it too is stable
  while the relative order of those findings is preserved.
* The canonicalisation is a small hand-written scanner, not :mod:`tokenize`, so IDs are identical on
  every supported Python version (3.12 changed how f-strings tokenise).

The legacy v1 ``fingerprint`` (``sha1(rule|file|line|code)``) is unrelated and left untouched.
Python 3.9 compatible; stdlib only.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
from dataclasses import dataclass
from typing import Any, Hashable, List, Optional, Sequence, Tuple

from pyspector.findings.model import FINDING_ID_PREFIX

#: Number of hex digits of the sha256 digest kept in the ID.
ID_HEX_LENGTH = 16

_IDENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_STRING_PREFIX_CHARS = frozenset("rRbBuUfF")


# --------------------------------------------------------------------------------------------
# Normalisation helpers
# --------------------------------------------------------------------------------------------

def normalize_path(path: Optional[str], root: Optional[str] = None) -> str:
    """Return ``path`` as a POSIX path relative to ``root`` (when given and the path is inside it).

    Windows separators become ``/``; ``.``/``..``/duplicate separators are collapsed lexically (no
    filesystem access); a leading ``./`` is dropped.  A path outside ``root`` is returned normalised but
    otherwise unchanged.  ``None``/empty yields ``""``.
    """
    if not path:
        return ""
    pn = posixpath.normpath(str(path).replace("\\", "/"))
    if root:
        r = posixpath.normpath(str(root).replace("\\", "/"))
        if pn == r:
            return "."
        prefix = r if r.endswith("/") else r + "/"
        if pn.startswith(prefix):
            return pn[len(prefix):]
    return pn


def normalize_whitespace(text: Optional[str]) -> str:
    """Collapse every run of whitespace (including newlines) to one space and strip the ends.

    This is the plain textual normalisation; use :func:`canonical_expression` for code, which also
    understands strings and comments.
    """
    if not text:
        return ""
    return " ".join(str(text).split())


def normalize_quotes(literal: str) -> str:
    """Normalise one Python string literal (prefix + delimiters + body) to double quotes.

    The prefix is lower-cased.  Single quotes are swapped for double quotes only when that needs no
    escaping, so the literal's value never changes.  Not a string literal -> returned unchanged.
    """
    i = 0
    while i < len(literal) and literal[i] in _STRING_PREFIX_CHARS:
        i += 1
    prefix, rest = literal[:i], literal[i:]
    if not rest or rest[0] not in "'\"":
        return literal
    prefix = prefix.lower()
    if rest.startswith("'''") and rest.endswith("'''") and len(rest) >= 6:
        body = rest[3:-3]
        if '"' not in body and "\\" not in body[-1:]:
            return prefix + '"""' + body + '"""'
        return prefix + rest
    if rest.startswith('"""') and rest.endswith('"""') and len(rest) >= 6:
        return prefix + rest
    if len(rest) >= 2 and rest[0] == "'" and rest[-1] == "'":
        body = rest[1:-1]
        if '"' not in body:
            return prefix + '"' + body + '"'
    return prefix + rest


def _scan_string(text: str, start: int) -> int:
    """Return the index just past the string literal whose opening quote is at ``start``.

    Unterminated literals consume the rest of the text (never raises)."""
    quote = text[start]
    triple = text[start:start + 3] == quote * 3
    delim = quote * 3 if triple else quote
    i = start + len(delim)
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if text.startswith(delim, i):
            return i + len(delim)
        if c == "\n" and not triple:
            return i  # unterminated single-line literal: stop at the newline
        i += 1
    return n


def canonical_expression(expr: Optional[str]) -> str:
    """Canonical form of a (possibly fragmentary) Python expression for identity hashing.

    * comments and line continuations are dropped;
    * whitespace outside string literals is removed unless it separates two identifier characters;
    * string literals keep their exact value but use double quotes and a lower-case prefix.

    Never raises; garbage in gives deterministic garbage out.
    """
    if not expr:
        return ""
    text = str(expr)
    out: List[str] = []
    pending_space = False
    i, n = 0, len(text)

    def emit(chunk: str) -> None:
        nonlocal pending_space
        if pending_space and out:
            if out[-1][-1] in _IDENT_CHARS and chunk[0] in _IDENT_CHARS:
                out.append(" ")
        pending_space = False
        out.append(chunk)

    while i < n:
        c = text[i]
        if c in " \t\r\n\f\v":
            pending_space = True
            i += 1
            continue
        if c == "\\" and i + 1 < n and text[i + 1] in "\r\n":
            pending_space = True
            i += 2
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            pending_space = True
            continue
        if c in "'\"":
            end = _scan_string(text, i)
            emit(normalize_quotes(text[i:end]))
            i = end
            continue
        if c in _IDENT_CHARS:
            j = i
            while j < n and text[j] in _IDENT_CHARS:
                j += 1
            word = text[i:j]
            if (
                j < n and text[j] in "'\""
                and len(word) <= 2 and all(ch in _STRING_PREFIX_CHARS for ch in word)
            ):
                end = _scan_string(text, j)
                emit(normalize_quotes(text[i:end]))
                i = end
                continue
            emit(word)
            i = j
            continue
        emit(c)
        i += 1
    return "".join(out)


def normalize_call(call: Optional[str]) -> str:
    """Canonical spelling of a sink call name: no whitespace, no ``await``, no trailing ``()``."""
    if not call:
        return ""
    text = str(call).strip()
    if text.startswith("await ") or text.startswith("await\t"):
        text = text[len("await"):].strip()
    text = "".join(text.split())
    while text.endswith("()"):
        text = text[:-2]
    return text


def normalize_function(qualname: Optional[str]) -> str:
    """Canonical enclosing-function qualname (``"View.post"``); module level -> ``""``."""
    if not qualname:
        return ""
    text = "".join(str(qualname).split())
    return "" if text in ("<module>", "module") else text


def argument_selector(
    index: Optional[int] = None,
    keyword: Optional[str] = None,
    receiver: bool = False,
    expression: Optional[str] = None,
) -> str:
    """Identify *which* argument of the sink call is dangerous, independent of its source text.

    ``receiver`` -> ``"receiver"``; keyword -> ``"kw:<name>"``; positional -> ``"arg:<index>"``.  When
    none is known the canonicalised argument expression is used (``"expr:..."``), or ``"none"``.
    """
    if receiver:
        return "receiver"
    if keyword:
        return "kw:%s" % str(keyword).strip()
    if index is not None:
        return "arg:%d" % int(index)
    canon = canonical_expression(expression)
    return "expr:%s" % canon if canon else "none"


# --------------------------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class IdentityComponents:
    """The already-normalised ID components except the occurrence index."""

    rule_id: str
    family: str
    file: str
    function: str
    sink_call: str
    argument_selector: str
    source_kind: str
    source_expression: str

    def key(self) -> Tuple[str, ...]:
        """Hashable grouping key used for occurrence-index assignment."""
        return (
            self.rule_id, self.family, self.file, self.function, self.sink_call,
            self.argument_selector, self.source_kind, self.source_expression,
        )

    def finding_id(self, occurrence_index: int = 0) -> str:
        return _hash_components(list(self.key()) + [int(occurrence_index)])


def make_components(
    *,
    rule_id: str,
    family: str,
    file: Optional[str],
    function: Optional[str],
    sink_call: Optional[str],
    argument_selector: str = "none",
    source_kind: Optional[str] = None,
    source_expression: Optional[str] = None,
    root: Optional[str] = None,
) -> IdentityComponents:
    """Normalise raw values into :class:`IdentityComponents`."""
    return IdentityComponents(
        rule_id=str(rule_id or "").strip(),
        family=str(family or "").strip(),
        file=normalize_path(file, root),
        function=normalize_function(function),
        sink_call=normalize_call(sink_call),
        argument_selector=str(argument_selector or "none").strip(),
        source_kind=(str(source_kind).strip().lower() if source_kind else "unknown"),
        source_expression=canonical_expression(source_expression),
    )


def _hash_components(components: Sequence[Any]) -> str:
    payload = json.dumps(list(components), separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return FINDING_ID_PREFIX + digest[:ID_HEX_LENGTH]


def compute_finding_id(
    *,
    rule_id: str,
    family: str,
    file: Optional[str],
    function: Optional[str] = None,
    sink_call: Optional[str] = None,
    argument_selector: str = "none",
    source_kind: Optional[str] = None,
    source_expression: Optional[str] = None,
    occurrence_index: int = 0,
    root: Optional[str] = None,
) -> str:
    """Compute the stable finding ID.  All textual inputs are normalised here, so callers may pass raw
    values; passing already-normalised values is idempotent.  No line/column parameter exists on
    purpose."""
    comp = make_components(
        rule_id=rule_id, family=family, file=file, function=function, sink_call=sink_call,
        argument_selector=argument_selector, source_kind=source_kind,
        source_expression=source_expression, root=root,
    )
    return comp.finding_id(occurrence_index)


def assign_occurrence_indexes(entries: Sequence[Tuple[Hashable, Tuple[int, int]]]) -> List[int]:
    """Assign ``occurrence_index`` values.

    ``entries`` is a sequence of ``(key, (line, col))`` pairs where ``key`` is
    :meth:`IdentityComponents.key` (or any hashable).  Entries sharing a key are ranked by position
    (ties keep input order) and numbered from 0.  The result is aligned with the input order.
    """
    groups: dict = {}
    for idx, (key, _pos) in enumerate(entries):
        groups.setdefault(key, []).append(idx)
    result = [0] * len(entries)
    for members in groups.values():
        members.sort(key=lambda i: (entries[i][1][0], entries[i][1][1], i))
        for rank, i in enumerate(members):
            result[i] = rank
    return result


def is_finding_id(value: Any) -> bool:
    """True when ``value`` has the shape of a v1 semantic finding ID."""
    if not isinstance(value, str) or not value.startswith(FINDING_ID_PREFIX):
        return False
    tail = value[len(FINDING_ID_PREFIX):]
    return len(tail) == ID_HEX_LENGTH and all(ch in "0123456789abcdef" for ch in tail)


def legacy_fingerprint(rule_id: str, file_path: str, line_number: int, code: str) -> str:
    """The PySpector v1 fingerprint (``sha1("rule|file|line|code")``), kept for compatibility."""
    unique = "%s|%s|%s|%s" % (rule_id, file_path, line_number, (code or "").strip())
    return hashlib.sha1(unique.encode("utf-8")).hexdigest()
