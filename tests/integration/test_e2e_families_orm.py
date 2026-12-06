"""End to end: ORM family verifier through ``VerificationEngine`` + ``LocalSandbox`` on Flask fixture
apps emulating the Django ORM sinks (``raw``/``extra``/``order_by``/``values_list``) plus a SQLAlchemy
``text()`` fixture (skipped when SQLAlchemy is not installed in the venv)."""
from __future__ import annotations

import ast
import shutil
import sys
from pathlib import Path
from typing import List, Optional

import pytest

pytest.importorskip("flask")

from pyspector.findings.model import (  # noqa: E402
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo,
)
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"

ORM = dict(rule_id="ORM002", family="orm-injection", sink_family="django-queryset", verifier="orm")


def make_descriptor(root: Path, marker: str, *, call: str, route: str, source_name: str = "x",
                    arg_index: Optional[int] = 0, arg_keyword: Optional[str] = None, flow_shape="direct",
                    fid: str = "1", rel: str = "app.py", **meta) -> FindingDescriptor:
    meta = {**ORM, **meta}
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
        flow_shape=flow_shape, request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind="http-query", name=source_name),
        required_inputs=[InputSpec(name=source_name, location="query", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["GET"], handler="h")),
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
    assert result.oracle.kind == "sql-differential" and result.verifier == "orm"
    assert result.sink_observation.matched_planned_sink and result.sink_observation.carries_canary
    assert any(c.kind == "negative" and c.passed for c in result.controls)
    assert any(c.kind == "legitimate" and c.passed for c in result.controls)
    if technique:
        assert result.plan.shape["technique"] == technique


# --------------------------------------------------------------------------------------------
# vulnerable shapes
# --------------------------------------------------------------------------------------------

def test_raw_and_extra_where_are_verified(workspace):
    root = workspace.copy("orm_raw_extra")
    d1 = make_descriptor(root, "SINK-RAW", call="Entry.objects.raw", route="/entries/search",
                         source_name="title", flow_shape="concat", fid="1")
    d2 = make_descriptor(root, "SINK-EXTRA", call="Entry.objects.extra", route="/entries/filter",
                         source_name="where", arg_index=None, arg_keyword="where", fid="2")
    results = workspace.verify(root, [d1, d2])
    assert_verified(results[d1.finding_id], "boolean")
    assert_verified(results[d2.finding_id], "boolean")


def test_order_by_and_values_list_are_verified(workspace):
    root = workspace.copy("orm_order_values")
    d1 = make_descriptor(root, "SINK-ORDER", call="Entry.objects.order_by", route="/entries",
                         source_name="sort", fid="3")
    d2 = make_descriptor(root, "SINK-VALUES", call="Entry.objects.values_list", route="/entries/column",
                         source_name="field", fid="4")
    results = workspace.verify(root, [d1, d2])
    assert_verified(results[d1.finding_id], "order")
    assert_verified(results[d2.finding_id], "computed")


# --------------------------------------------------------------------------------------------
# safe variants
# --------------------------------------------------------------------------------------------

def test_allowlisted_sort_and_column_are_not_verified(workspace):
    root = workspace.copy("orm_safe_allowlist")
    d1 = make_descriptor(root, "SINK-ORDER-SAFE", call="Entry.objects.order_by", route="/entries",
                         source_name="sort", flow_shape="wrapper-call", fid="5")
    d2 = make_descriptor(root, "SINK-VALUES-SAFE", call="Entry.objects.values_list", route="/entries/column",
                         source_name="field", flow_shape="wrapper-call", fid="6")
    results = workspace.verify(root, [d1, d2])
    assert results[d1.finding_id].outcome == "not-reproduced" and not results[d1.finding_id].is_verified()
    assert results[d2.finding_id].outcome == "not-reproduced" and not results[d2.finding_id].is_verified()


def test_bound_params_are_not_verified(workspace):
    root = workspace.copy("orm_safe_params")
    d1 = make_descriptor(root, "SINK-RAW-PARAMS", call="Entry.objects.raw", route="/entries/search",
                         source_name="title", fid="7")
    d2 = make_descriptor(root, "SINK-EXTRA-PARAMS", call="Entry.objects.extra", route="/entries/filter",
                         source_name="title", arg_index=None, arg_keyword="where", fid="8")
    results = workspace.verify(root, [d1, d2])
    for d in (d1, d2):
        r = results[d.finding_id]
        assert r.outcome in ("skipped", "not-reproduced") and not r.is_verified()


# --------------------------------------------------------------------------------------------
# false-verification negatives
# --------------------------------------------------------------------------------------------

def test_crash_page_is_not_verified(workspace):
    root = workspace.copy("orm_false_positives")
    d = make_descriptor(root, "SINK-CRASH", call="Entry.objects.raw", route="/crash", source_name="title", fid="9")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()


def test_validated_order_key_is_not_verified(workspace):
    root = workspace.copy("orm_false_positives")
    d = make_descriptor(root, "SINK-ORDERED", call="Entry.objects.order_by", route="/ordered",
                        source_name="sort", fid="10")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()


def test_secret_gated_raw_is_not_verified(workspace):
    root = workspace.copy("orm_false_positives")
    d = make_descriptor(root, "SINK-SECRET", call="Entry.objects.raw", route="/secret", source_name="title", fid="11")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()


def test_value_in_sql_comment_is_not_verified(workspace):
    root = workspace.copy("orm_false_positives")
    d = make_descriptor(root, "SINK-IGNORED", call="Entry.objects.raw", route="/ignored", source_name="note", fid="12")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()


# --------------------------------------------------------------------------------------------
# SQLAlchemy text() (optional dependency)
# --------------------------------------------------------------------------------------------

def test_sqlalchemy_text_is_verified(workspace):
    pytest.importorskip("sqlalchemy")
    root = workspace.copy("orm_sqlalchemy_text")
    d1 = make_descriptor(root, "SINK-TEXT", call="conn.execute", route="/products", source_name="name",
                         flow_shape="wrapper-call", verifier="sql", family="sql-injection",
                         sink_family="sqlalchemy-text", fid="13")
    d2 = make_descriptor(root, "SINK-ORDER-TEXT", call="conn.execute", route="/products/sorted",
                         source_name="sort", flow_shape="wrapper-call", verifier="sql", family="sql-injection",
                         sink_family="sqlalchemy-text", fid="14")
    results = workspace.verify(root, [d1, d2])
    assert_verified(results[d1.finding_id])
    assert_verified(results[d2.finding_id])
