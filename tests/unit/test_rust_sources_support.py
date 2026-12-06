"""Shared helpers for ``test_rust_sources_*.py`` (request-source coverage of the Rust core).

The fixtures under ``tests/fixtures/rust_regression`` named ``*_sources.py`` mark every statement the
scanner must report with ``# VULN <RULE> <source-kind>[:<name>]`` and every look-alike that must stay
silent with ``# SAFE <reason>``; the expectations are derived from those markers (never from line
numbers), so a fixture can be edited as long as the markers stay on the dangerous line.

Fixtures are fed to ``run_scan`` through ``python_files_data`` with **relative** names: the scanner's
default exclusions skip ``*/tests/fixtures/*`` and the taint engine skips paths that look like tests.
"""
from __future__ import annotations

import ast
import json
import re
import tempfile
import warnings
from pathlib import Path
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rust_regression"

#: Fixture groups scanned together (urlconfs must sit next to their views).
GROUPS: Dict[str, List[str]] = {
    "aiohttp": ["aiohttp_sources.py"],
    "starlette": ["starlette_sources.py"],
    "flask": ["flask_sources.py"],
    "django": ["django_sources.py", "django_sources_urls.py"],
    "drf": ["drf_sources.py", "drf_sources_urls.py"],
}

_MARKER = re.compile(r"\S\s*#\s*(VULN\s+[A-Z][A-Z0-9_]+\b.*|SAFE\s+[a-z][\w-]*)\s*$")


class Marker(NamedTuple):
    file: str
    line: int
    flag: str                 # VULN | SAFE
    rule: Optional[str]       # VULN only
    kind: Optional[str]       # VULN only: expected semantic source kind
    name: Optional[str]       # VULN only: expected semantic source name (None = not asserted)
    text: str                 # the statement


def encode(src: str) -> str:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore")
        return json.dumps(ast.parse(src), cls=AstEncoder)


def scan_files(files: Dict[str, str], rules: Optional[str] = None) -> list:
    data = [{"file_path": n, "content": c, "ast_json": encode(c)} for n, c in files.items()]
    # an empty directory as the scan root: only the AST/taint engines see the (relative) files
    with tempfile.TemporaryDirectory(prefix="pys_src_") as root:
        return list(run_scan(root, rules or get_default_rules(), {"exclude": []}, data))


def read_fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def scan_group(group: str) -> list:
    return scan_files({name: read_fixture(name) for name in GROUPS[group]})


def markers(name: str) -> List[Marker]:
    out: List[Marker] = []
    for no, line in enumerate(read_fixture(name).splitlines(), start=1):
        m = _MARKER.search(line)
        if not m:
            continue
        flag, _, rest = m.group(1).partition(" ")
        statement = line[: m.start() + 1].strip()
        if flag == "SAFE":
            out.append(Marker(name, no, flag, None, None, None, statement))
            continue
        parts = rest.split()
        rule = parts[0]
        kind, _, src_name = (parts[1] if len(parts) > 1 else "").partition(":")
        out.append(Marker(name, no, flag, rule, kind or None, src_name or None, statement))
    return out


def group_markers(group: str) -> List[Marker]:
    return [m for name in GROUPS[group] for m in markers(name)]


def reported(issues: Iterable[Any]) -> Set[Tuple[str, str, int]]:
    return {(i.file_path, i.rule_id, i.line_number) for i in issues}


def payload(issue: Any) -> Dict[str, Any]:
    assert issue.semantic_json, f"{issue.rule_id}@{issue.line_number} has no semantic_json"
    return json.loads(issue.semantic_json)


def issue_at(issues: Sequence[Any], file: str, line: int, rule: Optional[str] = None) -> Any:
    hits = [i for i in issues if i.file_path == file and i.line_number == line and (rule is None or i.rule_id == rule)]
    assert len(hits) == 1, f"{file}:{line} {rule}: {[(i.rule_id, i.line_number) for i in issues if i.file_path == file and i.line_number == line]}"
    return hits[0]


def expected_set(group: str) -> Set[Tuple[str, str, int]]:
    return {(m.file, m.rule, m.line) for m in group_markers(group) if m.flag == "VULN" and m.rule}


def safe_lines(group: str) -> Set[Tuple[str, int]]:
    return {(m.file, m.line) for m in group_markers(group) if m.flag == "SAFE"}


# ---- self-tests of the marker machinery --------------------------------------------------------------------

def test_marker_regex_ignores_prose_and_reads_rule_kind_and_name() -> None:
    import test_rust_sources_support as me

    assert me._MARKER.search('"""Every statement carries ``# VULN <RULE> <source-kind>``; ``# SAFE <reason>``."""') is None
    assert me._MARKER.search("that looks dangerous but must stay silent carries ``# SAFE <reason>``.  The tests derive") is None
    line = '    os.system("x" + host)  # VULN PY103 http-query:host'
    m = me._MARKER.search(line)
    assert m and m.group(1) == "VULN PY103 http-query:host"
    assert me._MARKER.search("    os.system(x)  # SAFE int-coerced").group(1) == "SAFE int-coerced"
    assert me._MARKER.search("# VULN PY103 http-query:host") is None       # a comment line is not a statement


def test_every_sources_fixture_has_markers_of_both_kinds() -> None:
    for group, names in GROUPS.items():
        flags = [m.flag for m in group_markers(group)]
        assert "VULN" in flags and "SAFE" in flags, group
        for m in group_markers(group):
            if m.flag == "VULN":
                assert m.rule and m.kind and m.kind.startswith(("http-", "network")), m
