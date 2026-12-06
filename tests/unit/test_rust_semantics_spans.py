"""AST end spans: Python encoder -> cache -> parallel front end -> Rust core.

``end_lineno`` / ``end_col_offset`` let the core copy the exact source text of calls, arguments and
decorators into a finding.  These tests pin the encoder output, the cache schema bump, the disk /
in-memory round trip, the worker-process path and the end-to-end use of the spans by the core.
"""
from __future__ import annotations

import ast
import json
import tempfile
import warnings
from pathlib import Path
from typing import Any, Dict, Iterator
from unittest.mock import patch

import pytest

from pyspector import _parallel
from pyspector._ast_encode import AstEncoder, parse_and_encode
from pyspector._rust_core import run_scan
from pyspector.ast_cache import CACHE_VERSION, IncrementalAstCache
from pyspector.cli import get_python_file_asts
from pyspector.config import get_default_rules

SRC = 'import os\n\ndef run(host):\n    msg = "héllo"; os.system("ping " + host)\n    return msg\n'


def _walk(node: Any) -> Iterator[Dict[str, Any]]:
    if isinstance(node, dict):
        if "node_type" in node:
            yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def _strip_end(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: _strip_end(v) for k, v in node.items() if k not in ("end_lineno", "end_col_offset")}
    if isinstance(node, list):
        return [_strip_end(v) for v in node]
    return node


def _scan(content: str, ast_json: str, name: str = "app.py") -> list:
    data = [{"file_path": name, "content": content, "ast_json": ast_json}]
    with tempfile.TemporaryDirectory(prefix="pys_spans_") as root:
        return list(run_scan(root, get_default_rules(), {"exclude": []}, data))


# ---------------------------------------------------------------------------------------------
# encoder
# ---------------------------------------------------------------------------------------------

def test_encoder_emits_spans_matching_ast_including_utf8_byte_offsets() -> None:
    tree = ast.parse(SRC)
    encoded = json.loads(json.dumps(tree, cls=AstEncoder))
    calls = [n for n in _walk(encoded) if n["node_type"] == "Call"]
    assert len(calls) == 1
    call = [n for n in ast.walk(tree) if isinstance(n, ast.Call)][0]
    assert calls[0]["end_lineno"] == call.end_lineno == 4
    assert calls[0]["end_col_offset"] == call.end_col_offset
    # the string literal contains a two-byte character: offsets are UTF-8 *bytes*, not code points
    line = SRC.splitlines()[3].encode("utf-8")
    assert line[calls[0]["col_offset"]:calls[0]["end_col_offset"]] == b'os.system("ping " + host)'


def test_every_positioned_node_has_both_end_fields_and_unpositioned_have_none() -> None:
    encoded = json.loads(json.dumps(ast.parse(SRC), cls=AstEncoder))
    for node in _walk(encoded):
        positioned = node["lineno"] != -1
        assert ("end_lineno" in node) == positioned, node["node_type"]
        assert ("end_col_offset" in node) == positioned, node["node_type"]
    types = {n["node_type"] for n in _walk(encoded)}
    assert {"Module", "Add"} <= types  # operators / Module are emitted without positions


# ---------------------------------------------------------------------------------------------
# cache
# ---------------------------------------------------------------------------------------------

def test_cache_version_was_bumped_past_the_span_free_schema() -> None:
    assert CACHE_VERSION >= 4


def test_cache_round_trip_keeps_spans_memory_and_disk(tmp_path: Path) -> None:
    p = tmp_path / "mod.py"
    p.write_text(SRC, encoding="utf-8")
    cache = IncrementalAstCache(cache_dir=tmp_path / "cache")
    first = cache.get_ast_json(p, SRC)
    # the chunked build and the plain encoder describe the same tree (key order/spacing may differ)
    assert json.loads(first) == json.loads(parse_and_encode(str(p), SRC))
    assert '"end_lineno"' in first
    again = cache.get_ast_json(p, SRC)               # L1 hit
    assert again == first
    cold = IncrementalAstCache(cache_dir=tmp_path / "cache")
    assert cold.get_ast_json(p, SRC) == first        # L2 (disk) hit


def test_stale_span_free_disk_entry_is_ignored(tmp_path: Path) -> None:
    p = tmp_path / "old.py"
    p.write_text(SRC, encoding="utf-8")
    cache = IncrementalAstCache(cache_dir=tmp_path / "cache")
    cache.get_ast_json(p, SRC)
    disk = cache._disk_path(p)
    assert disk is not None and disk.exists()
    # rewrite the entry as a version-3 file (no spans) that otherwise matches the content hash
    entry = json.loads(disk.read_text(encoding="utf-8"))
    entry["version"] = 3
    disk.write_text(json.dumps(entry), encoding="utf-8")
    fresh = IncrementalAstCache(cache_dir=tmp_path / "cache")
    assert '"end_lineno"' in fresh.get_ast_json(p, SRC)  # rebuilt, not served from the v3 entry


def test_edited_file_reuses_unchanged_chunks_without_losing_spans(tmp_path: Path) -> None:
    p = tmp_path / "chunks.py"
    v1 = "def a(x):\n    return x + 1\n\n\ndef b(y):\n    return y * 2\n"
    v2 = v1.replace("return y * 2", "return y * 3")
    p.write_text(v1, encoding="utf-8")
    cache = IncrementalAstCache(cache_dir=None)
    cache.get_ast_json(p, v1)
    p.write_text(v2, encoding="utf-8")
    second = cache.get_ast_json(p, v2)
    assert json.loads(second) == json.loads(parse_and_encode(str(p), v2))
    funcs = [n for n in _walk(json.loads(second)) if n["node_type"] == "FunctionDef"]
    assert [(f["lineno"], f["end_lineno"]) for f in funcs] == [(1, 2), (5, 6)]


# ---------------------------------------------------------------------------------------------
# parallel front end
# ---------------------------------------------------------------------------------------------

class _PoolSpy:
    """Counts process pools actually started (the pool is an optimisation and may silently fall
    back to one process; these tests must prove the worker path ran)."""

    def __init__(self) -> None:
        self.started = 0
        self._real = _parallel.ProcessPoolExecutor

    def __call__(self, *a: Any, **kw: Any) -> Any:
        self.started += 1
        return self._real(*a, **kw)


def test_worker_processes_produce_the_same_json_with_spans(tmp_path: Path) -> None:
    for i in range(6):
        (tmp_path / f"m{i}.py").write_text(SRC.replace("run", f"run{i}"), encoding="utf-8")
    serial = get_python_file_asts(tmp_path, parallel=False)
    spy = _PoolSpy()
    with patch.object(_parallel, "MIN_TASKS", 2), patch.object(_parallel, "MIN_TOTAL_COST", 0), patch.object(
        _parallel, "MAX_WORKERS", 2
    ), patch.object(_parallel, "ProcessPoolExecutor", spy):
        pooled = get_python_file_asts(tmp_path, parallel=True)
    assert spy.started == 1, "the worker-process path was not exercised"
    assert [f["file_path"] for f in pooled] == [f["file_path"] for f in serial]
    assert [f["ast_json"] for f in pooled] == [f["ast_json"] for f in serial]
    assert all('"end_lineno"' in f["ast_json"] for f in pooled)


def test_cache_backed_batch_with_workers_keeps_spans(tmp_path: Path) -> None:
    paths = []
    for i in range(6):
        p = tmp_path / f"c{i}.py"
        p.write_text(SRC.replace("run", f"run{i}"), encoding="utf-8")
        paths.append(p)
    cache = IncrementalAstCache(cache_dir=tmp_path / "cache")
    spy = _PoolSpy()
    with patch.object(_parallel, "MIN_TASKS", 2), patch.object(_parallel, "MIN_TOTAL_COST", 0), patch.object(
        _parallel, "MAX_WORKERS", 2
    ), patch.object(_parallel, "ProcessPoolExecutor", spy):
        out = cache.get_ast_json_batch([(p, p.read_text(encoding="utf-8")) for p in paths], parallel=True)
    assert spy.started == 1, "the worker-process path was not exercised"
    assert all(isinstance(o, str) and '"end_lineno"' in o for o in out)


# ---------------------------------------------------------------------------------------------
# Rust core
# ---------------------------------------------------------------------------------------------

REQUEST_SRC = (
    "import os\n"
    "from flask import Flask, request\n"
    "app = Flask(__name__)\n"
    "\n"
    "@app.route('/ping')\n"
    "def ping():\n"
    "    host = request.args.get('host')\n"
    "    os.system('ping ' + host)\n"
    "    return 'ok'\n"
)


def _ast_json(src: str) -> str:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore")
        return json.dumps(ast.parse(src), cls=AstEncoder)


def test_core_uses_spans_for_exact_expression_text() -> None:
    issues = [i for i in _scan(REQUEST_SRC, _ast_json(REQUEST_SRC)) if i.rule_id == "PY103"]
    assert len(issues) == 1
    sem = json.loads(issues[0].semantic_json)
    assert sem["source"]["expression"] == "request.args.get('host')"
    assert sem["sink"]["call"] == "os.system"
    assert sem["sink"]["arg_expression"] == "'ping ' + host"
    lines = REQUEST_SRC.splitlines()
    sink = sem["sink"]
    assert lines[sink["line"] - 1][sink["col"]:sink["end_col"]] == "os.system('ping ' + host)"
    assert lines[sink["arg_line"] - 1][sink["arg_col"]:sink["arg_end_col"]] == "'ping ' + host"


def test_core_accepts_ast_json_without_spans_and_reports_the_same_issues() -> None:
    with_spans = _ast_json(REQUEST_SRC)
    legacy = json.dumps(_strip_end(json.loads(with_spans)))
    new = _scan(REQUEST_SRC, with_spans)
    old = _scan(REQUEST_SRC, legacy)
    assert sorted((i.rule_id, i.line_number) for i in new) == sorted((i.rule_id, i.line_number) for i in old)
    assert new  # sanity: the fixture really produces findings
    for issue in old:  # degraded but present and parseable
        assert json.loads(issue.semantic_json)["v"] == 1


def test_core_tolerates_unparseable_ast_json() -> None:
    assert _scan("x = 1\n", "{}") == []


@pytest.mark.parametrize("src", ["def f(\n    a,\n    b=1,\n):\n    return a\n", "x = [\n  1,\n  2,\n]\n"])
def test_multiline_nodes_have_end_lines_after_start(src: str) -> None:
    for node in _walk(json.loads(_ast_json(src))):
        if "end_lineno" in node:
            assert node["end_lineno"] >= node["lineno"]
