"""Permanent regression guard for the Rust core's *issue set*.

The semantic layer (``Issue.semantic_json``) only describes findings; it must never change which
findings are reported.  The purpose-built fixtures under ``tests/fixtures/rust_regression`` exercise
the sink families of ARCHITECTURE 5.5 (command/code execution, SSTI, deserialization, SQL, path
operations, SSRF, redirects, XSS, logging, dynamic attributes, string formatting, plaintext
passwords) in Flask, FastAPI/Starlette, Django (function, class-based and DRF views) and aiohttp
handlers.  The expected ``(rule_id, line)`` sets below were recorded with the engine *before* the
semantic layer existed; any difference is a detection regression.

The fixtures are fed to ``run_scan`` through ``python_files_data`` with **relative** file names:
the scanner's default exclusions skip ``*/tests/fixtures/*`` so the directory itself is never
scanned, and the taint engine skips paths that look like test files.
"""
from __future__ import annotations

import ast
import json
import tempfile
import warnings
from pathlib import Path
from typing import Dict, List, Set, Tuple

import pytest

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rust_regression"

# Fixture groups scanned together (the Django group needs the urlconf next to the views).
GROUPS: Dict[str, List[str]] = {
    "flask": ["flask_app.py"],
    "fastapi": ["fastapi_app.py"],
    "aiohttp": ["aiohttp_app.py"],
    "django": ["django_views.py", "django_cbv.py", "drf_views.py", "django_urls.py"],
}

# (file, rule_id, line) recorded with the pre-semantic engine.
EXPECTED: Dict[str, Set[Tuple[str, str, int]]] = {
    "flask": {
        ("flask_app.py", "PY103", 29), ("flask_app.py", "PY102", 36), ("flask_app.py", "PY001", 43),
        ("flask_app.py", "PY305", 49), ("flask_app.py", "SSTI001", 56), ("flask_app.py", "PY002", 62),
        ("flask_app.py", "PY107", 68), ("flask_app.py", "PY101", 76), ("flask_app.py", "OPEN1149", 83),
        ("flask_app.py", "SSRF_001", 90), ("flask_app.py", "SSRF_001", 96),
        ("flask_app.py", "OPEN_REDIRECT001", 102), ("flask_app.py", "PY105", 108),
        ("flask_app.py", "LOG741", 114), ("flask_app.py", "GETATTR828", 121),
        ("flask_app.py", "SETATTR831", 127), ("flask_app.py", "FORMAT864", 134),
        ("flask_app.py", "PY103", 139), ("flask_app.py", "PY103", 146), ("flask_app.py", "PY103", 152),
        ("flask_app.py", "PY102", 159), ("flask_app.py", "PY103", 164),
        ("flask_app.py", "PLAIN_PWD001", 170), ("flask_app.py", "PY103", 180),
    },
    "fastapi": {
        ("fastapi_app.py", "PY103", 40), ("fastapi_app.py", "PY103", 46), ("fastapi_app.py", "PY102", 52),
        ("fastapi_app.py", "PY001", 59), ("fastapi_app.py", "SSRF_001", 71),
        ("fastapi_app.py", "LOG741", 81), ("fastapi_app.py", "GETATTR828", 87),
        ("fastapi_app.py", "PLAIN_PWD001", 92), ("fastapi_app.py", "PY103", 97),
        ("fastapi_app.py", "PY002", 103), ("fastapi_app.py", "PY107", 108),
        ("fastapi_app.py", "PY103", 113), ("fastapi_app.py", "PY001", 124),
        ("fastapi_app.py", "PY305", 129),
    },
    "aiohttp": {
        ("aiohttp_app.py", "PY103", 19), ("aiohttp_app.py", "PY102", 27), ("aiohttp_app.py", "PY103", 34),
        ("aiohttp_app.py", "PY001", 41), ("aiohttp_app.py", "PY002", 61), ("aiohttp_app.py", "PY103", 83),
        # request sources modelled by the F2b request-source work (cookie / header / match_info reads)
        ("aiohttp_app.py", "PY103", 48), ("aiohttp_app.py", "LOG741", 71), ("aiohttp_app.py", "PY103", 77),
    },
    "django": {
        ("django_cbv.py", "PY103", 18), ("django_cbv.py", "PY102", 23), ("django_cbv.py", "PY103", 30),
        ("django_cbv.py", "PY001", 40),
        ("django_views.py", "PY103", 25), ("django_views.py", "PY102", 32),
        ("django_views.py", "PY001", 39), ("django_views.py", "PY305", 46),
        ("django_views.py", "PY105", 52), ("django_views.py", "PY002", 57),
        ("django_views.py", "PY107", 62), ("django_views.py", "PY101", 69),
        ("django_views.py", "OPEN1149", 76), ("django_views.py", "SSRF_001", 82),
        ("django_views.py", "OPEN_REDIRECT001", 87), ("django_views.py", "OPEN_REDIRECT001", 92),
        ("django_views.py", "LOG741", 97), ("django_views.py", "GETATTR828", 103),
        ("django_views.py", "PLAIN_PWD001", 108), ("django_views.py", "PATH813", 135),
        ("drf_views.py", "PY103", 22), ("drf_views.py", "PY001", 35), ("drf_views.py", "PY103", 43),
        ("drf_views.py", "PY106", 49), ("drf_views.py", "PY103", 57),
        # request sources modelled by the F2b request-source work (COOKIES / META / DRF data)
        ("django_views.py", "PY103", 118), ("django_views.py", "PY103", 124),
        ("drf_views.py", "PY103", 26), ("drf_views.py", "PY103", 63),
    },
}

# Statements that look dangerous but must NOT be reported (untainted data, sinks the rules do not
# model): (group, file, exact statement text).
NOT_REPORTED = [
    ("flask", "flask_app.py", "return str(len(word))"),
    ("fastapi", "fastapi_app.py", "return RedirectResponse(next_url)"),
    ("fastapi", "fastapi_app.py", "resp = await client.get(url)"),
    ("django", "django_views.py", "return HttpResponse(str(len(word)))"),
    ("aiohttp", "aiohttp_app.py", "raise web.HTTPFound(target)"),
]


def _encode(src: str) -> str:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore")
        return json.dumps(ast.parse(src), cls=AstEncoder)


def scan_group(group: str) -> list:
    data = []
    for name in GROUPS[group]:
        content = (FIXTURES / name).read_text(encoding="utf-8")
        data.append({"file_path": name, "content": content, "ast_json": _encode(content)})
    # an empty directory as the scan root: only the AST/taint engines see the (relative) files
    with tempfile.TemporaryDirectory(prefix="pys_rr_") as root:
        return list(run_scan(root, get_default_rules(), {"exclude": []}, data))


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_issue_set_is_unchanged(group: str) -> None:
    found = {(i.file_path, i.rule_id, i.line_number) for i in scan_group(group)}
    missing = sorted(EXPECTED[group] - found)
    extra = sorted(found - EXPECTED[group])
    assert not missing and not extra, f"{group}: missing={missing} extra={extra}"


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_issue_set_is_deterministic(group: str) -> None:
    """The engine iterates hash maps; the reported set must not depend on iteration order."""
    runs = {tuple(sorted((i.file_path, i.rule_id, i.line_number) for i in scan_group(group))) for _ in range(4)}
    assert len(runs) == 1


@pytest.mark.parametrize("group,name,text", NOT_REPORTED)
def test_negative_cases_stay_silent(group: str, name: str, text: str) -> None:
    lines = (FIXTURES / name).read_text(encoding="utf-8").splitlines()
    numbers = [no for no, line in enumerate(lines, start=1) if line.strip() == text]
    assert len(numbers) == 1, f"fixture drifted: {text!r} found on lines {numbers}"
    reported = {(i.file_path, i.line_number) for i in scan_group(group)}
    assert (name, numbers[0]) not in reported


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_every_issue_carries_parseable_semantic_json(group: str) -> None:
    for issue in scan_group(group):
        assert issue.semantic_json, f"{issue.rule_id}@{issue.line_number} has no semantic_json"
        data = json.loads(issue.semantic_json)
        assert data["v"] == 1
        assert data["kind"] in ("taint", "ast", "pattern")
        for key in ("function", "source", "sink", "trace", "flow_shape", "framework", "inputs"):
            assert key in data, key


def test_fixtures_are_valid_python_and_not_named_like_tests() -> None:
    for names in GROUPS.values():
        for name in names:
            assert not name.startswith("test_") and not name.endswith("_test.py")
            ast.parse((FIXTURES / name).read_text(encoding="utf-8"))
