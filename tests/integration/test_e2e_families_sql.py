"""End to end: SQL family verifier through ``VerificationEngine`` + ``LocalSandbox`` on Flask fixture apps
(real Flask adapter, real instrumentation, sqlite files).  Vulnerable shapes verify with controls; safe
variants and false-verification negatives never do."""
from __future__ import annotations

import ast
import json
import shutil
import sys
import tempfile
import warnings
from pathlib import Path
from typing import Dict, List, Optional

import pytest

pytest.importorskip("flask")

from pyspector.findings.model import (  # noqa: E402
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo,
)
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"

SQL = dict(rule_id="PY101", family="sql-injection", sink_family="db-execute", verifier="sql")


def make_descriptor(root: Path, marker: str, *, call: str, route: str, source_name: str = "name",
                    source_kind: str = "http-query", methods=("GET",), flow_shape: str = "concat",
                    encoding: str = "query", arg_index: Optional[int] = 0, arg_keyword: Optional[str] = None,
                    fid: str = "1", rel: str = "app.py", **meta) -> FindingDescriptor:
    meta = {**SQL, **meta}
    src = (root / rel).read_text(encoding="utf-8")
    line = next(i for i, text in enumerate(src.split("\n"), 1) if marker in text)
    best = None
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno <= line <= node.end_lineno \
                and ast.unparse(node.func).replace(" ", "") == call.replace(" ", ""):
            if best is None or node.lineno >= best.lineno:
                best = node
    assert best is not None, "call %s not found at line %d" % (call, line)
    if arg_keyword:
        arg_node = next(k.value for k in best.keywords if k.arg == arg_keyword)
    elif arg_index is not None:
        arg_node = best.args[arg_index]
    else:
        arg_node = best.func.value
    return FindingDescriptor(
        finding_id="pys1-" + fid.rjust(16, "0"), fingerprint="f" * 40, classification="causal",
        sink=SinkInfo(call=call, location=Location(file=rel, line=best.lineno, col=best.col_offset,
                                                   end_line=best.end_lineno, end_col=best.end_col_offset),
                      argument=ArgumentInfo(index=None if arg_keyword else arg_index, keyword=arg_keyword,
                                            expression=ast.get_source_segment(src, arg_node) or "",
                                            receiver=arg_index is None and not arg_keyword)),
        file_path=rel, line_number=best.lineno, code=src.split("\n")[best.lineno - 1].strip(),
        flow_shape=flow_shape, request_encoding=encoding,
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind=source_kind, name=source_name),
        required_inputs=[InputSpec(name=source_name, location=encoding, role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=list(methods), handler="h")),
        **meta)


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    work = tmp_path / "work"
    work.mkdir()

    class Space:
        def copy(self, name: str) -> Path:
            dest = tmp_path / ("app_" + name)
            shutil.copytree(FIXTURES / name, dest)
            return dest

        def verify(self, root: Path, descriptors: List[FindingDescriptor], attempts: int = 6):
            options = VerifyOptions(runtime="local", install_deps=False, python=sys.executable, oracle_wait_s=0.6,
                                    max_attempts=attempts, work_root=str(work),
                                    limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
            return VerificationEngine(root, options).verify(descriptors)

    return Space()


def assert_verified(result, technique: Optional[str] = None):
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.oracle.kind == "sql-differential"
    assert result.sink_observation.matched_planned_sink and result.sink_observation.carries_canary
    assert any(c.kind == "negative" and c.passed and not c.effect_observed for c in result.controls)
    assert any(c.kind == "legitimate" and c.passed for c in result.controls)
    assert result.reproduction.requests
    if technique:
        assert result.plan.shape["technique"] == technique


# --------------------------------------------------------------------------------------------
# vulnerable shapes
# --------------------------------------------------------------------------------------------

def test_concat_in_single_quoted_literal_is_verified(workspace):
    root = workspace.copy("sql_concat_quoted")
    d = make_descriptor(root, "SINK-CONCAT", call="cur.execute", route="/users", fid="1")
    r = workspace.verify(root, [d])[d.finding_id]
    assert_verified(r, "boolean")
    names = {c.name for c in r.controls}
    assert {"negative", "contradiction", "legitimate"} <= names
    assert r.oracle.detail.startswith("rows ")


def test_fstring_with_trailing_order_by_is_verified(workspace):
    root = workspace.copy("sql_concat_quoted")
    d = make_descriptor(root, "SINK-FSTRING", call="conn.execute", route="/by-email", source_name="email",
                        flow_shape="f-string", fid="2")
    assert_verified(workspace.verify(root, [d])[d.finding_id], "boolean")


def test_numeric_slot_and_in_list_html_output_are_verified(workspace):
    root = workspace.copy("sql_fstring_numeric")
    d1 = make_descriptor(root, "SINK-NUMERIC", call="cur.execute", route="/item", source_name="id",
                         flow_shape="f-string", fid="3")
    d2 = make_descriptor(root, "SINK-IN-LIST", call="cur.execute", route="/items", source_name="ids",
                         flow_shape="percent-format", fid="4")
    results = workspace.verify(root, [d1, d2])
    assert_verified(results[d1.finding_id], "boolean")
    assert_verified(results[d2.finding_id], "boolean")


def test_like_search_posted_as_form_is_verified(workspace):
    root = workspace.copy("sql_percent_like")
    d = make_descriptor(root, "SINK-LIKE", call="cur.execute", route="/search", source_name="q",
                        source_kind="http-form", methods=("POST",), flow_shape="percent-format",
                        encoding="form", fid="5")
    r = workspace.verify(root, [d])[d.finding_id]
    assert_verified(r, "boolean")
    assert r.plan.request.method == "POST" and r.plan.request.encoding == "form"


def test_union_technique_verifies_when_forced_by_a_recipe(workspace):
    from pyspector.verify.planning import StrategyHint
    from pyspector.verify.recipes_runtime import ListRecipeBook

    root = workspace.copy("sql_concat_quoted")
    d = make_descriptor(root, "SINK-CONCAT", call="cur.execute", route="/users", fid="6")
    book = ListRecipeBook([StrategyHint(recipe_id="exploit-union", maturity="stable", payload_family="union")])
    options = VerifyOptions(runtime="local", install_deps=False, python=sys.executable, oracle_wait_s=0.6,
                            max_attempts=3, work_root=str(root.parent / "work"), recipes=book,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
    (root.parent / "work").mkdir(exist_ok=True)
    r = VerificationEngine(root, options).verify([d])[d.finding_id]
    assert_verified(r, "union")
    assert r.plan.oracle.params["marker"] in json.dumps(r.plan.oracle.params)


# --------------------------------------------------------------------------------------------
# safe variants
# --------------------------------------------------------------------------------------------

def test_parameterised_query_is_not_verified(workspace):
    root = workspace.copy("sql_safe_param")
    d = make_descriptor(root, "SINK-PARAM", call="cur.execute", route="/users", flow_shape="direct", fid="7")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome in ("skipped", "not-reproduced") and not r.is_verified()


def test_int_cast_is_not_verified(workspace):
    root = workspace.copy("sql_safe_cast")
    d = make_descriptor(root, "SINK-CAST", call="cur.execute", route="/item", source_name="id",
                        flow_shape="f-string", fid="8")
    r = workspace.verify(root, [d])[d.finding_id]
    # the framework parses the input as an int: no payload can cross it, so no attempt is spent
    assert r.outcome == "skipped" and not r.is_verified() and not r.attempts
    assert "parsed as int" in r.reason


def test_escaped_quotes_are_not_verified(workspace):
    root = workspace.copy("sql_safe_escaped")
    d = make_descriptor(root, "SINK-ESCAPED", call="cur.execute", route="/users", fid="9")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()
    # the planned sink WAS reached with the canary: only the effect is missing
    assert any(a.sink_observed for a in r.attempts) and not any(a.effect_observed for a in r.attempts)


# --------------------------------------------------------------------------------------------
# false-verification negatives
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("marker,route,fid", [
    ("SINK-CRASH", "/crash", "10"),          # 200 page reflecting the payload and the database error text
    ("SINK-IGNORES", "/ignores", "11"),      # the value lands in a SQL comment: result never depends on it
    ("SINK-UNREACHED", "/unreached", "12"),  # vulnerable statement only behind a secret token
    ("SINK-STRIPPED", "/stripped", "13"),    # quotes removed: the literal cannot be closed
])
def test_false_verification_negatives(workspace, marker, route, fid):
    root = workspace.copy("sql_false_positives")
    d = make_descriptor(root, marker, call="get_db().execute", route=route, fid=fid)
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome != "verified" and not r.is_verified()
    assert r.outcome == "not-reproduced"
    assert not any(a.effect_observed for a in r.attempts)


def test_stale_database_content_cannot_verify(workspace):
    """A database that ALREADY contains rows carrying a marker-like value does not fake the differential:
    the baseline request sees the same rows, so nothing is widened."""
    root = workspace.copy("sql_false_positives")
    import sqlite3
    db = sqlite3.connect(str(root / "users.db"))
    db.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT)")
    db.executemany("INSERT INTO users (name) VALUES (?)", [("pysstale00000000",), ("pysstale11111111",)])
    db.commit()
    db.close()
    d = make_descriptor(root, "SINK-IGNORES", call="get_db().execute", route="/ignores", fid="14")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced"


# --------------------------------------------------------------------------------------------
# real scanner descriptor
# --------------------------------------------------------------------------------------------

def test_descriptor_from_the_real_scanner_is_verified(workspace):
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules
    from pyspector.findings.enrich import descriptors_from_issues

    root = workspace.copy("sql_concat_quoted")
    code = (root / "app.py").read_text(encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
    files = [{"file_path": "app.py", "content": code, "ast_json": ast_json}]
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
    descriptors = descriptors_from_issues(issues, str(root))
    sink_line = next(i for i, t in enumerate(code.split("\n"), 1) if "SINK-CONCAT" in t)
    picked = [d for d in descriptors if d.verifier == "sql" and d.sink.location.line == sink_line]
    if not picked or getattr(issues[0], "semantic_json", None) is None:
        pytest.skip("scanner produced no driveable sql descriptor (semantic_json not populated)")
    d = picked[0]
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "verified", r.reason
    assert_verified(r)
