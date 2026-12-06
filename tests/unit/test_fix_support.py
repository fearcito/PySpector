"""Shared helpers for the ``test_fix_*`` tests (no tests of its own).

Kept in a ``test_fix_`` module because the fix work package owns only that name pattern; pytest imports
``tests/unit`` flat, so the sibling modules do ``from test_fix_support import ...``.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pyspector.findings.model import (
    ArgumentInfo,
    FindingDescriptor,
    Location,
    SinkInfo,
    SourceInfo,
)
from pyspector.fix import registry
from pyspector.fix.operators.base import Edit, build_context

OPERATOR_ID = "shell-free-argument-execution"
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "fix"


#: One scratch root for every helper-created project; removed when the interpreter exits.
_SCRATCH = tempfile.TemporaryDirectory(prefix="pyspector-fixtest-")


def scratch_dir() -> Path:
    """A fresh empty directory under the module's scratch root."""
    return Path(tempfile.mkdtemp(dir=_SCRATCH.name))


def dedent(src: str) -> str:
    return textwrap.dedent(src).lstrip("\n")


def make_descriptor(
    file: str = "app.py",
    line: int = 1,
    call: str = "os.system",
    *,
    col: Optional[int] = None,
    end_line: Optional[int] = None,
    end_col: Optional[int] = None,
    family: str = "command-injection",
    arg_index: Optional[int] = None,
    arg_keyword: Optional[str] = None,
    finding_id: str = "pys1-0123456789abcdef",
) -> FindingDescriptor:
    loc = Location(file=file, line=line, col=col or 0, end_line=end_line, end_col=end_col)
    return FindingDescriptor(
        finding_id=finding_id,
        fingerprint="fp",
        rule_id="TEST001",
        family=family,
        sink_family=call.replace(".", "-"),
        classification="causal",
        sink=SinkInfo(call=call, location=loc, argument=ArgumentInfo(index=arg_index, keyword=arg_keyword)),
        file_path=file,
        line_number=line,
        source=SourceInfo(expression="request.args.get('h')", kind="http-query"),
    )


def write_project(root: Path, files: Dict[str, Any]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(dedent(content), encoding="utf-8", newline="")
    return root


def line_of(source: str, needle: str) -> int:
    for idx, text in enumerate(source.split("\n"), 1):
        if needle in text:
            return idx
    raise AssertionError("%r not in source" % needle)


def fix_source(source: str, line: int, call: str, params: Optional[Dict[str, Any]] = None,
               tmp_path: Optional[Path] = None, **desc_kw: Any) -> Edit:
    """Run the shell-free operator on ``source`` (written to a temp project) and return its Edit.

    Raises :class:`NoSafeFix` on refusal; ``AssertionError`` when the operator does not match.
    """
    holder = Path(tmp_path) if tmp_path is not None else scratch_dir()
    holder.mkdir(parents=True, exist_ok=True)
    (holder / "app.py").write_bytes(source if isinstance(source, bytes) else source.encode("utf-8"))
    ctx = build_context(holder, make_descriptor("app.py", line, call, **desc_kw))
    op = registry.get(OPERATOR_ID)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OPERATOR_ID, params or {})
    edit = op.apply(match, validated)
    problems = op.postconditions(ctx, edit, validated)
    assert not problems, problems
    return edit


def run_python(code: str, cwd: Path, *args: str, timeout: float = 30.0) -> subprocess.CompletedProcess:
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8",
           "PYTHONPATH": str(cwd)}
    return subprocess.run([sys.executable, "-c", code, *args], cwd=str(cwd), env=env, capture_output=True,
                          text=True, timeout=timeout)


def run_module_function(module_source: str, func: str, value: str, cwd: Path) -> Tuple[subprocess.CompletedProcess, Path]:
    """Write ``module_source`` as ``case.py`` in ``cwd`` and run ``case.<func>(value)``."""
    cwd.mkdir(parents=True, exist_ok=True)
    (cwd / "case.py").write_text(module_source, encoding="utf-8", newline="")
    proc = run_python("import sys, case; r = case.%s(sys.argv[1]); print(repr(r))" % func, cwd, value)
    return proc, cwd


def call_span(source: str, line: int, nth: int = 0) -> Dict[str, int]:
    """The ``ast`` span (UTF-8 BYTE columns) of the ``nth`` call starting on ``line``."""
    import ast

    tree = ast.parse(source if isinstance(source, str) else source.decode("utf-8"))
    calls = sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line),
                   key=lambda n: (n.col_offset, -n.end_col_offset))
    node = calls[nth]
    return {"col": node.col_offset, "end_line": node.end_lineno, "end_col": node.end_col_offset}


def fixed(source: str, call: str, needle: Optional[str] = None, **params: Any) -> str:
    """The fixed source for the first line containing ``needle`` (default ``<call>(``)."""
    src = dedent(source)
    line = line_of(src, needle or (call + "("))
    return fix_source(src, line, call, params or None).new_source


def apply_unified_diff(old: str, diff: str) -> str:
    """Minimal, strict unified-diff applier (single file) used to prove a diff is whole and exact."""
    import re

    from pyspector.fix.diffing import split_lines

    src = split_lines(old)
    out: List[str] = []
    pos = 0
    last_kind = ""
    lines = diff.split("\n")
    i = 0
    while i < len(lines) and not lines[i].startswith("@@"):
        i += 1
    while i < len(lines):
        header = lines[i]
        if not header.startswith("@@"):
            i += 1
            continue
        m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", header)
        assert m, header
        start = int(m.group(1)) - (0 if m.group(2) == "0" else 1)
        out.extend(src[pos:start])
        pos = start
        i += 1
        while i < len(lines) and not lines[i].startswith("@@"):
            raw = lines[i]
            i += 1
            if raw.startswith("\\"):
                # "\ No newline at end of file": strip the terminator of the previous emitted/consumed line
                if out and out[-1].endswith("\n") and last_kind != "-":
                    out[-1] = out[-1][:-1] if not out[-1].endswith("\r\n") else out[-1][:-2]
                continue
            if raw == "" and i >= len(lines):
                break
            kind, text = raw[:1], raw[1:]
            # lines keep their terminator in the diff (split on "\n" removed it): restore from source/context
            if kind in (" ", "-"):
                original = src[pos]
                assert original.rstrip("\r\n") == text.rstrip("\r"), (original, text)
                pos += 1
                if kind == " ":
                    out.append(original)
            else:
                nl = "\r\n" if text.endswith("\r") else "\n"
                out.append(text.rstrip("\r") + nl)
            last_kind = kind
    out.extend(src[pos:])
    return "".join(out)
