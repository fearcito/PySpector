"""Whole, stable unified diffs for fix proposals.

Invariants
    * Headers are stable (``--- a/<path>`` / ``+++ b/<path>``; ``/dev/null`` for created files), carry no
      timestamps, and paths are POSIX relative with no leading ``./`` or ``/``.
    * A diff is **never truncated**: it is the complete patch or the empty string (identical input).
    * Line endings are preserved byte for byte (CRLF stays CRLF); lines are split exactly like Python's
      tokenizer does (``\\r\\n``, ``\\n``, ``\\r`` only - never form feeds or unicode separators).
    * A missing newline at the end of a file is reported with git's ``\\ No newline at end of file``.
    * Multi-file diffs are ordered by path so the same change always renders identically.

Pure functions; Python 3.9 compatible.
"""
from __future__ import annotations

import difflib
import re
from typing import List, Optional, Sequence, Tuple

_LINE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")
_NO_EOL = "\\ No newline at end of file\n"


def split_lines(text: str) -> List[str]:
    """Split ``text`` into lines keeping their terminators (``\\r\\n``, ``\\r`` and ``\\n`` only)."""
    return _LINE.findall(text)


def clean_path(path: str) -> str:
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def _elements(text: str) -> List[str]:
    lines = split_lines(text)
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] = lines[-1] + "\n" + _NO_EOL
    return lines


def unified_diff(old: Optional[str], new: Optional[str], path: str, *, context: int = 3) -> str:
    """Unified diff of one file; ``old``/``new`` ``None`` mean the file does not exist on that side."""
    path = clean_path(path)
    if old == new:
        return ""
    a = _elements(old or "")
    b = _elements(new or "")
    fromfile = "a/" + path if old is not None else "/dev/null"
    tofile = "b/" + path if new is not None else "/dev/null"
    out = difflib.unified_diff(a, b, fromfile=fromfile, tofile=tofile, n=context, lineterm="\n")
    return "".join(out)


def multi_file_diff(changes: Sequence[Tuple[str, Optional[str], Optional[str]]], *, context: int = 3) -> str:
    """Concatenated diffs of ``(path, old_text, new_text)`` triples, ordered by path."""
    parts: List[str] = []
    for path, old, new in sorted(changes, key=lambda c: clean_path(c[0])):
        parts.append(unified_diff(old, new, path, context=context))
    return "".join(parts)


def diff_paths(diff: str) -> List[str]:
    """The ``b/`` paths a diff touches (in order, de-duplicated)."""
    seen: List[str] = []
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target.startswith("b/"):
                target = target[2:]
            elif target == "/dev/null":
                continue
            if target not in seen:
                seen.append(target)
    return seen


def diff_stats(diff: str) -> Tuple[int, int, int]:
    """``(files, added lines, removed lines)`` of a unified diff."""
    files = added = removed = 0
    for line in diff.split("\n"):
        if line.startswith("+++ "):
            files += 1
        elif line.startswith("--- "):
            continue
        elif line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1
    return files, added, removed


def changed_ranges(old: str, new: str) -> List[Tuple[int, int]]:
    """1-based inclusive ``(first, last)`` line ranges of ``old`` that were replaced or deleted
    (insertions are reported as an empty-width range at the line they precede: ``(n, n - 1)``)."""
    a = split_lines(old)
    b = split_lines(new)
    ranges: List[Tuple[int, int]] = []
    for tag, i1, i2, _j1, _j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        ranges.append((i1 + 1, i2))
    return ranges


def touches_lines(old: str, new: str, first: int, last: int) -> bool:
    """True when the change replaces/deletes any line in ``[first, last]`` of ``old``."""
    for lo, hi in changed_ranges(old, new):
        if hi >= lo and lo <= last and hi >= first:
            return True
    return False
