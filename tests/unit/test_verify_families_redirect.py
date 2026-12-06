"""Unit tests for the open-redirect family verifier: URL-context analysis, payload-shape rendering
and ``evaluate`` (``Location``-header based, no request to the rendered destination)."""
from __future__ import annotations

from typing import Optional

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, TraceStep
from pyspector.verify.families.base import EvalContext
from pyspector.verify.families.redirect import (
    RedirectShapeSpec,
    RedirectVerifier,
    analyze_url_context,
    points_at,
    redirect_payload_specs,
    render_redirect_value,
)
from pyspector.verify.models import ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.sandbox.base import HttpResult


def descriptor(expression="target", code="redirect(target)", source_name="target", flow_shape="direct",
              line=5) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "b" * 16, fingerprint="f" * 40, rule_id="OPEN_REDIRECT001",
        family="open-redirect", sink_family="redirect", classification="causal",
        sink=SinkInfo(call="flask.redirect", location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=0, expression=expression)),
        verifier="redirect", file_path="app.py", line_number=line, code=code, flow_shape=flow_shape,
        request_encoding="query",
        trace=[TraceStep(kind="param", location=Location(file="app.py", line=1), expression=source_name)],
    )


# --------------------------------------------------------------------------------------------
# analyze_url_context
# --------------------------------------------------------------------------------------------

def test_direct_flow_is_whole_control():
    d = descriptor(flow_shape="direct")
    assert analyze_url_context(d).position == "whole"


def test_scheme_only_prefix_is_authority_control():
    d = descriptor(flow_shape="concat", expression="'https://' + host", source_name="host")
    assert analyze_url_context(d).position == "authority"


def test_scheme_and_literal_host_is_fixed():
    d = descriptor(flow_shape="concat", expression="'https://app.example.com/' + path", source_name="path")
    assert analyze_url_context(d).position == "fixed"


# --------------------------------------------------------------------------------------------
# payload shapes
# --------------------------------------------------------------------------------------------

def test_protocol_relative_only_offered_for_whole_control():
    whole_ids = [s.shape_id for s in redirect_payload_specs("whole")]
    authority_ids = [s.shape_id for s in redirect_payload_specs("authority")]
    assert "protocol-relative" in whole_ids
    assert "protocol-relative" not in authority_ids


def test_render_absolute_and_protocol_relative_and_userinfo():
    abs_val = render_redirect_value(RedirectShapeSpec("absolute", "x"), "whole", "http", "127.0.0.1:9", "/r/t")
    rel_val = render_redirect_value(RedirectShapeSpec("protocol-relative", "x"), "whole", "http", "127.0.0.1:9", "/r/t")
    user_val = render_redirect_value(RedirectShapeSpec("userinfo", "x"), "whole", "http", "127.0.0.1:9", "/r/t")
    assert abs_val == "http://127.0.0.1:9/r/t"
    assert rel_val == "//127.0.0.1:9/r/t"
    assert user_val == "http://trusted.internal@127.0.0.1:9/r/t"


def test_authority_rendering_omits_scheme():
    val = render_redirect_value(RedirectShapeSpec("absolute", "x"), "authority", "https", "127.0.0.1:9", "/r/t")
    assert val == "127.0.0.1:9/r/t"


# --------------------------------------------------------------------------------------------
# points_at
# --------------------------------------------------------------------------------------------

def test_points_at_absolute_match():
    assert points_at("http://127.0.0.1:9000/r/tok", "127.0.0.1:9000") is True


def test_points_at_protocol_relative_match():
    assert points_at("//127.0.0.1:9000/r/tok", "127.0.0.1:9000") is True


def test_points_at_userinfo_match():
    assert points_at("http://trusted@127.0.0.1:9000/r/tok", "127.0.0.1:9000") is True


def test_points_at_relative_path_is_false():
    assert points_at("/dashboard", "127.0.0.1:9000") is False


def test_points_at_different_host_is_false():
    assert points_at("http://other.example/x", "127.0.0.1:9000") is False


def test_points_at_empty_location_is_false():
    assert points_at("", "127.0.0.1:9000") is False


# --------------------------------------------------------------------------------------------
# evaluate
# --------------------------------------------------------------------------------------------

def make_plan(netloc="127.0.0.1:9000") -> ExploitPlan:
    return ExploitPlan(
        plan_id="p1", finding_id="f1", family="open-redirect", verifier="redirect", framework="flask",
        sink=SinkTarget(sink_id="f1", file="app.py", line=5, call="flask.redirect"),
        request=RequestSpec(method="GET", path="/go", query={"next": ["x"]}),
        oracle=OracleSpec(kind="redirect-location", params={"target_netloc": netloc}),
    )


class FakeRunningApp:
    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def request(self, spec):
        return HttpResult(status=200)


def test_evaluate_redirect_to_oracle_is_observed():
    plan = make_plan()
    resp = HttpResult(status=302, headers={"location": "http://127.0.0.1:9000/r/tok"})
    ctx = EvalContext(plan=plan, responses=[resp], run=FakeRunningApp())
    outcome = RedirectVerifier().evaluate(ctx)
    assert outcome.effect_observed is True


def test_evaluate_redirect_to_relative_path_is_not_observed():
    plan = make_plan()
    resp = HttpResult(status=302, headers={"location": "/dashboard"})
    ctx = EvalContext(plan=plan, responses=[resp], run=FakeRunningApp())
    outcome = RedirectVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_evaluate_non_redirect_status_is_not_observed():
    plan = make_plan()
    resp = HttpResult(status=200, headers={"location": "http://127.0.0.1:9000/r/tok"})
    ctx = EvalContext(plan=plan, responses=[resp], run=FakeRunningApp())
    outcome = RedirectVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_evaluate_no_response_is_not_observed():
    plan = make_plan()
    ctx = EvalContext(plan=plan, responses=[], run=FakeRunningApp())
    outcome = RedirectVerifier().evaluate(ctx)
    assert outcome.effect_observed is False
