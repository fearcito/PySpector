"""Tests for the ORM family verifier: which SQL fragment each Django/SQLAlchemy sink's attacker value
becomes, refusals (bound args, table slots), and plan construction.  The differential oracle itself is
exercised by ``test_verify_families_sql.py`` (``orm`` reuses ``SqlDifferentialVerifier.evaluate``
unchanged); this module checks the plans this verifier actually builds carry the right technique."""
from __future__ import annotations

from typing import Optional

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, SourceInfo
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import PlanContext
from pyspector.verify.families.orm import OrmVerifier, analyze_orm_context
from pyspector.verify.models import RequestSpec
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.recipes_runtime import RequestRecipe


def descriptor(call, expression, *, index: Optional[int] = 0, keyword: Optional[str] = None,
               sink_family="django-queryset", source_name="x", flow_shape="direct", line=2) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "b" * 16, fingerprint="f" * 40, rule_id="ORM002", family="orm-injection",
        sink_family=sink_family, classification="causal", verifier="orm",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=index, keyword=keyword, expression=expression)),
        file_path="app.py", line_number=line, code=call, flow_shape=flow_shape, request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind="http-query", name=source_name),
    )


def analyze(source, call, expr, **kw):
    d = descriptor(call, expr, **kw)
    return analyze_orm_context(d, source_text=source)


# --------------------------------------------------------------------------------------------
# raw()
# --------------------------------------------------------------------------------------------

def test_raw_quoted_literal_is_a_select_slot():
    source = "def h(title):\n    Entry.objects.raw(\"SELECT id FROM e WHERE t = '\" + title + \"'\")\n"
    sc = analyze(source, "Entry.objects.raw", "title", source_name="title")
    assert sc.statement == "select" and sc.quote == "single" and sc.django and sc.refusal is None


def test_raw_bound_params_has_no_slot():
    source = "def h(title):\n    Entry.objects.raw('SELECT id FROM e WHERE t = %s', [title])\n"
    sc = analyze(source, "Entry.objects.raw", "title", source_name="title")
    assert sc.refusal and "no attacker-controlled slot" in sc.refusal


# --------------------------------------------------------------------------------------------
# extra()
# --------------------------------------------------------------------------------------------

def test_extra_where_is_a_where_fragment():
    source = "def h(cond):\n    Entry.objects.extra(where=[cond])\n"
    sc = analyze(source, "Entry.objects.extra", "cond", index=None, keyword="where", source_name="cond")
    assert sc.kind == "where" and sc.django


def test_extra_select_is_a_select_list_expression():
    source = "def h(expr):\n    Entry.objects.extra(select={'alias': expr})\n"
    sc = analyze(source, "Entry.objects.extra", "expr", index=None, keyword="select", source_name="expr")
    assert sc.kind == "expression" and sc.position == "select-list"


def test_extra_order_by_is_an_order_slot():
    source = "def h(key):\n    Entry.objects.extra(order_by=[key])\n"
    sc = analyze(source, "Entry.objects.extra", "key", index=None, keyword="order_by", source_name="key")
    assert sc.kind == "order" and sc.position == "order"


def test_extra_tables_and_params_are_refused():
    source = "def h(t):\n    Entry.objects.extra(tables=[t])\n"
    sc = analyze(source, "Entry.objects.extra", "t", index=None, keyword="tables", source_name="t")
    assert sc.refusal and "table-name slot" in sc.refusal
    source = "def h(p):\n    Entry.objects.extra(where=['t = %s'], params=[p])\n"
    sc = analyze(source, "Entry.objects.extra", "p", index=None, keyword="params", source_name="p")
    assert sc.refusal and "bound parameters" in sc.refusal


# --------------------------------------------------------------------------------------------
# order_by() / values() / values_list()
# --------------------------------------------------------------------------------------------

def test_order_by_is_an_order_slot():
    source = "def h(sort):\n    Entry.objects.order_by(sort)\n"
    sc = analyze(source, "Entry.objects.order_by", "sort", source_name="sort")
    assert sc.kind == "order" and sc.position == "order" and sc.django


def test_values_list_is_a_column_slot():
    source = "def h(field):\n    Entry.objects.values_list(field)\n"
    sc = analyze(source, "Entry.objects.values_list", "field", source_name="field")
    assert sc.kind == "column" and not sc.alias_key


def test_values_keyword_alias_breakout_is_detected():
    source = "def h(slot):\n    Entry.objects.values(**{slot: F('id')})\n"
    d = descriptor("Entry.objects.values", "slot", index=None, keyword=None, source_name="slot")
    sc = analyze_orm_context(d, source_text=source)
    assert sc.alias_key is True and sc.kind == "column"


# --------------------------------------------------------------------------------------------
# sqlalchemy text()
# --------------------------------------------------------------------------------------------

def test_sqlalchemy_text_statement_is_select():
    source = "def h(uid):\n    db.session.execute(text(f\"SELECT * FROM users WHERE id = {uid}\"))\n"
    sc = analyze(source, "text", "f\"...\"", source_name="uid", sink_family="sqlalchemy-text")
    assert sc.statement == "select" and sc.quote == "none"


def test_sqlalchemy_text_inside_order_by_is_an_order_slot():
    source = "def h(sort):\n    Entry.query.order_by(text(sort))\n"
    sc = analyze(source, "text", "sort", source_name="sort", sink_family="sqlalchemy-text")
    assert sc.kind == "order" and sc.position == "order"


def test_sqlalchemy_text_inside_filter_is_a_where_fragment():
    source = "def h(cond):\n    Entry.query.filter(text(cond))\n"
    sc = analyze(source, "text", "cond", source_name="cond", sink_family="sqlalchemy-text")
    assert sc.kind == "where"


# --------------------------------------------------------------------------------------------
# fallback (no project source)
# --------------------------------------------------------------------------------------------

def test_fallback_without_source_uses_expression_or_sink_kind():
    d = descriptor("Entry.objects.order_by", "sort", source_name="sort")
    sc = analyze_orm_context(d, source_text=None)
    assert sc.kind == "order" and sc.position == "order"
    d = descriptor("Entry.objects.raw", "", source_name="x", flow_shape="direct")
    sc = analyze_orm_context(d, source_text=None)
    assert sc.position == "whole"


# --------------------------------------------------------------------------------------------
# plans
# --------------------------------------------------------------------------------------------

class FakeAdapter:
    def variants(self, app, route, descr):
        return ["query"]

    def build_request(self, app, route, descr, value, variant):
        return RequestSpec(method="GET", path="/entries", query={"sort": [value]}, encoding=variant)


class FakeRoute:
    path = "/entries"
    methods = ["GET"]
    body_kind = "none"
    params: list = []


class FakeApp:
    framework = "fake"
    app_dir = "."


def make_ctx(d, source=None, tmp_path=None, limit=8):
    root = None
    if source is not None:
        (tmp_path / "app.py").write_text(source, encoding="utf-8")
        root = tmp_path
    return PlanContext(descriptor=d, app=FakeApp(), route=FakeRoute(), adapter=FakeAdapter(),
                      canary_factory=CanaryFactory(seed=11), canary_dir="/canary", oracle_url="http://oracle",
                      recipe=RequestRecipe(), limit=limit, project_root=root)


def test_build_plans_order_by_yields_order_technique(tmp_path):
    source = "def h(sort):\n    Entry.objects.order_by(sort)\n"
    d = descriptor("Entry.objects.order_by", "sort", source_name="sort")
    ctx = make_ctx(d, source, tmp_path)
    plans = OrmVerifier().build_plans(ctx)
    assert plans and all(p.shape["technique"] == "order" for p in plans)
    assert plans[0].oracle.kind == "sql-differential" and plans[0].verifier == "orm"


def test_build_plans_values_list_yields_computed_technique(tmp_path):
    source = "def h(field):\n    Entry.objects.values_list(field)\n"
    d = descriptor("Entry.objects.values_list", "field", source_name="field")
    ctx = make_ctx(d, source, tmp_path)
    plans = OrmVerifier().build_plans(ctx)
    assert plans and plans[0].shape["technique"] == "computed"
    assert plans[0].oracle.params["marker"]


def test_build_plans_extra_tables_refuses_with_note(tmp_path):
    source = "def h(t):\n    Entry.objects.extra(tables=[t])\n"
    d = descriptor("Entry.objects.extra", "t", index=None, keyword="tables", source_name="t")
    ctx = make_ctx(d, source, tmp_path)
    assert OrmVerifier().build_plans(ctx) == []
    assert any("table-name" in n for n in ctx.notes)


def test_orm_verifier_is_auto_discovered():
    families_base.reset_registry()
    try:
        verifier = families_base.get_verifier("orm")
        assert isinstance(verifier, OrmVerifier)
        assert "orm" not in families_base.registry_errors()
        assert verifier.families == ("orm-injection",)
    finally:
        families_base.reset_registry()
