"""Code-injection family verifier: sink classification, static slot analysis, payload shapes (harmlessness,
per-context rendering, fresh values, inert controls), ``evaluate``/``precheck`` positives and negatives and replay
consistency.  Offline; no sandbox (the engine-level tests live in ``tests/integration/test_e2e_families_code.py``)."""
from __future__ import annotations

import ast
import re
import shutil
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from pyspector.findings.model import (
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters.flask import ADAPTER
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.code import (
    CodeVerifier,
    code_shapes,
    code_sink_kind,
    eval_result_visible,
    locate_site,
    python_quote_state,
)
from pyspector.verify.models import ExploitPlan, ProbeObservation
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.planning import rebind_plan, sink_target_for
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"
CANARY_DIR = "/canary"


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def fixture(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def line_of(root: Path, rel: str, snippet: str) -> int:
    for i, text in enumerate((root / rel).read_text().splitlines(), 1):
        if snippet in text:
            return i
    raise AssertionError("snippet %r not found" % snippet)


def make_descriptor(root: Path, rel: str, snippet: str, *, call: str, source_name: str, route_path: str,
                    location: str = "query", methods: Optional[List[str]] = None,
                    flow_shape: str = "direct") -> FindingDescriptor:
    """A descriptor built from the fixture source (no scanner): the sink call at the line of ``snippet``."""
    line = line_of(root, rel, snippet)
    col = (root / rel).read_text().splitlines()[line - 1].index(call.split(".")[-1])
    return FindingDescriptor(
        finding_id="pys1-" + "c" * 16, fingerprint="f" * 40, rule_id="PY001", family="code-injection",
        sink_family="eval", classification="causal", verifier="code",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line, col=col),
                      argument=ArgumentInfo(index=0, expression=source_name)),
        file_path=rel, line_number=line, code=snippet, flow_shape=flow_shape,
        request_encoding=location,
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind="http-%s" % location,
                          name=source_name),
        required_inputs=[InputSpec(name=source_name, location=location, role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route_path, methods=methods or ["GET"])),
    )


def plan_ctx(root: Path, descriptor: FindingDescriptor, *, seed: int = 7, recipe: Optional[RequestRecipe] = None,
             limit: int = 8) -> PlanContext:
    app = ADAPTER.discover(root, ADAPTER.detect_all(root)[0])
    route = ADAPTER.resolve_route(app, descriptor)
    assert route is not None
    return PlanContext(descriptor=descriptor, app=app, route=route, adapter=ADAPTER,
                       canary_factory=CanaryFactory(seed=seed), canary_dir=CANARY_DIR,
                       oracle_url="http://127.0.0.1:9", sink=sink_target_for(descriptor),
                       recipe=recipe or RequestRecipe(), limit=limit, project_root=root)


def request_value(plan: ExploitPlan, name: str) -> str:
    req = plan.request
    if req.json is not None:
        return str(req.json[name])
    if req.form is not None:
        return req.form[name][0]
    return req.query[name][0]


def control_value(plan: ExploitPlan, kind: str, name: str) -> str:
    req = [c for c in plan.controls if c.kind == kind][0].request
    if req.json is not None:
        return str(req.json[name])
    if req.form is not None:
        return req.form[name][0]
    return req.query[name][0]


class FakeRun(RunningApp):
    """Minimal running app: a file table; ``request`` is never needed by the code verifier."""

    def __init__(self, files: Optional[Dict[str, bytes]] = None) -> None:
        self.files = dict(files or {})

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = CANARY_DIR

    def request(self, spec):
        return HttpResult(status=200)

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return path in self.files

    def read_file(self, path):
        return self.files.get(path)

    def oracle_hits(self, token=None):
        return []

    def oracle_put(self, name, value):
        pass

    def oracle_get(self, name):
        return None

    def oracle_clear(self):
        pass

    def is_running(self):
        return True

    def stop(self):
        pass


def bound(plan: ExploitPlan, token: Optional[str] = None) -> ProbeObservation:
    return ProbeObservation(sink_id=plan.sink.sink_id, file=plan.sink.file, line=plan.sink.line,
                            call=plan.sink.call, matched_planned_sink=True, carries_canary=True)


def eval_ctx(plan: ExploitPlan, body: str = "", *, files: Optional[Dict[str, bytes]] = None,
             observation: Optional[ProbeObservation] = None, control: Optional[str] = None,
             status: int = 200) -> EvalContext:
    ctl = None
    if control is not None:
        ctl = [c for c in plan.controls if c.name == control][0]
    return EvalContext(plan=plan, responses=[HttpResult(status=status, body=body.encode())], run=FakeRun(files),
                       observation=observation, control=ctl)


@pytest.fixture()
def calc(tmp_path):
    root = fixture(tmp_path, "code_eval_calc")
    d = make_descriptor(root, "app.py", "result = eval(expr)", call="eval", source_name="expr", route_path="/calc")
    return root, d


@pytest.fixture()
def formula(tmp_path):
    root = fixture(tmp_path, "code_exec_json")
    d = make_descriptor(root, "app.py", "exec(code, scope)", call="exec", source_name="code",
                        route_path="/api/formula", location="json", methods=["POST"])
    d.rule_id, d.sink_family = "PY305", "exec"
    return root, d


# --------------------------------------------------------------------------------------------
# registry / classification
# --------------------------------------------------------------------------------------------

def test_verifier_is_registered_and_supports_the_family():
    families_base.reset_registry()
    verifier = families_base.get_verifier("code")
    assert isinstance(verifier, CodeVerifier)
    assert "code" not in families_base.registry_errors()
    assert set(verifier.oracle_kinds) == {"response-contains", "canary-file"}


@pytest.mark.parametrize("call,kind", [
    ("eval", "eval"), ("builtins.eval", "eval"), ("ImageMath.eval", "eval"), ("exec", "exec"),
    ("builtins.exec", "exec"), ("compile", "compile"), ("ast.literal_eval", "literal"), ("os.system", "unknown"),
])
def test_code_sink_kind(call, kind):
    assert code_sink_kind(call) == kind


@pytest.mark.parametrize("prefix,state", [
    ("", "none"), ("x = ", "none"), ("'", "single"), ('"', "double"), ("'a' + '", "single"),
    ("'it\\'s ", "single"), ("\"it's\" + ", "none"), ("x = 1  # ", "comment"),
])
def test_python_quote_state(prefix, state):
    assert python_quote_state(prefix) == state


# --------------------------------------------------------------------------------------------
# static slot analysis
# --------------------------------------------------------------------------------------------

def _site(source: str, call: str, name: str = "expr", line: int = 3):
    d = FindingDescriptor(
        finding_id="pys1-" + "a" * 16, fingerprint="f" * 40, rule_id="PY001", family="code-injection",
        sink_family="eval", classification="causal", verifier="code",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=0, expression=name)),
        file_path="app.py", line_number=line, source=SourceInfo(expression="x", kind="http-query", name=name))
    return locate_site(d, textwrap.dedent(source))


def test_locate_site_concatenation_and_result_visibility():
    site = _site("""
        def h(expr):
            r = eval("2 * " + expr + " + 1")
            return str(r)
        """, "eval")
    assert site.known and not site.whole
    assert site.prefix == "2 * " and site.suffix == " + 1"
    assert eval_result_visible(site) is True


def test_locate_site_whole_argument_and_invisible_result():
    site = _site("""
        def h(expr):
            eval(expr)
            return "done"
        """, "eval")
    assert site.known and site.whole
    assert eval_result_visible(site) is False


def test_result_visible_when_call_is_inside_the_return_expression():
    site = _site("""
        def h(expr):
            return "r=%s" % eval(expr)
        """, "eval", line=3)
    assert eval_result_visible(site) is True


def test_locate_site_unknown_when_source_missing():
    d = FindingDescriptor(
        finding_id="pys1-" + "a" * 16, fingerprint="f", rule_id="PY001", family="code-injection",
        sink_family="eval", classification="causal",
        sink=SinkInfo(call="eval", location=Location(file="app.py", line=1)), file_path="app.py", line_number=1)
    site = locate_site(d, None)
    assert not site.known and site.call is None


# --------------------------------------------------------------------------------------------
# shapes
# --------------------------------------------------------------------------------------------

def test_eval_with_visible_result_prefers_arithmetic_then_marker():
    site = _site("""
        def h(expr):
            r = eval(expr)
            return str(r)
        """, "eval")
    shapes = code_shapes("eval", site)
    assert [s.family for s in shapes] == ["arithmetic", "marker"]


def test_eval_with_invisible_result_prefers_marker_and_recipe_can_reorder():
    site = _site("""
        def h(expr):
            eval(expr)
            return "ok"
        """, "eval")
    assert [s.family for s in code_shapes("eval", site)] == ["marker", "arithmetic"]
    assert [s.family for s in code_shapes("eval", site, prefer="arithmetic")] == ["arithmetic", "marker"]


def test_exec_only_gets_the_marker_shape():
    site = _site("""
        def h(code):
            exec(code)
        """, "exec", name="code")
    assert [s.family for s in code_shapes("exec", site)] == ["marker"]


def test_slot_in_a_comment_has_no_shape():
    site = _site("""
        def h(expr):
            eval("1  # " + expr)
        """, "eval")
    assert code_shapes("eval", site) == []


# --------------------------------------------------------------------------------------------
# build_plans: payloads, harmlessness, freshness, controls
# --------------------------------------------------------------------------------------------

def test_eval_plans_arithmetic_then_marker(calc):
    root, d = calc
    plans = CodeVerifier().build_plans(plan_ctx(root, d))
    assert [p.oracle.kind for p in plans] == ["response-contains", "canary-file"]
    assert all(p.verifier == "code" and p.family == "code-injection" for p in plans)


def test_arithmetic_payload_is_pure_arithmetic_and_evaluates_to_the_product(calc):
    root, d = calc
    plan = CodeVerifier().build_plans(plan_ctx(root, d))[0]
    value = request_value(plan, "expr")
    params = plan.oracle.params
    token = params["tokens"][0]
    # runs with NO builtins: nothing but literals and arithmetic can be in it
    assert eval(value, {"__builtins__": {}}, {}) == params["product"]
    a, b = params["operands"]
    assert a != b and a * b == params["product"] and 10 ** 4 < params["product"] < 10 ** 9
    assert token in value
    tree = ast.parse(value, mode="eval")
    assert not [n for n in ast.walk(tree) if isinstance(n, (ast.Call, ast.Attribute, ast.Name))]
    # the product never occurs in the payload itself (an echo cannot satisfy the oracle)
    assert str(params["product"]) not in value


def test_marker_payload_writes_only_the_token_inside_the_canary_dir(calc):
    root, d = calc
    plan = CodeVerifier().build_plans(plan_ctx(root, d))[1]
    value = request_value(plan, "expr")
    params = plan.oracle.params
    token, path = params["tokens"][0], params["marker_path"]
    assert path == "%s/%s_code.txt" % (CANARY_DIR, token)
    tree = ast.parse(value, mode="eval")
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    names = sorted(n.func.id if isinstance(n.func, ast.Name) else n.func.attr for n in calls)
    assert names == ["open", "write"]
    consts = sorted(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant))
    assert consts == sorted([path, "w", token])
    assert not re.search(r"\b(os|sys|subprocess|socket|urllib|http|__import__|system|popen)\b", value)
    assert plan.oracle.params["canary_dir"] == CANARY_DIR


def test_controls_are_inert_data_and_legit_is_a_plain_value(calc):
    root, d = calc
    for plan in CodeVerifier().build_plans(plan_ctx(root, d)):
        neg = control_value(plan, "negative", "expr")
        literal = ast.literal_eval(neg)          # a plain string literal: evaluating it runs nothing
        assert isinstance(literal, str)
        ctl_token = plan.oracle.params["controls"]["negative"]["tokens"][0]
        assert ctl_token in literal
        if plan.oracle.kind == "response-contains":
            a, b = plan.oracle.params["operands"]
            assert "%d*%d" % (a, b) in literal and str(plan.oracle.params["product"]) not in literal
        assert control_value(plan, "legitimate", "expr") == "2"
    assert [c.kind for c in plan.controls] == ["negative", "legitimate"]


def test_values_are_fresh_per_plan_and_recorded_in_tokens(calc):
    root, d = calc
    ctx = plan_ctx(root, d)
    plans = CodeVerifier().build_plans(ctx)
    seen = [t for p in plans for t in p.oracle.params["tokens"]]
    assert len(seen) == len(set(seen)) == 4
    assert all(t in ctx.canary_factory.issued for t in seen)
    again = CodeVerifier().build_plans(plan_ctx(root, d, seed=99))
    assert set(seen).isdisjoint(t for p in again for t in p.oracle.params["tokens"])


def test_exec_json_plan_uses_the_json_variant_and_marker(formula):
    root, d = formula
    plans = CodeVerifier().build_plans(plan_ctx(root, d))
    assert plans and all(p.oracle.kind == "canary-file" and p.request.encoding == "json" for p in plans)
    assert control_value(plans[0], "legitimate", "code") == "pass"
    value = request_value(plans[0], "code")
    ast.parse(value)                                  # a valid statement
    assert "open(" in value


def test_limit_and_recipe_payload_family(calc):
    root, d = calc
    assert len(CodeVerifier().build_plans(plan_ctx(root, d, limit=1))) == 1
    plans = CodeVerifier().build_plans(plan_ctx(root, d, recipe=RequestRecipe(payload_family="marker")))
    assert plans[0].oracle.kind == "canary-file"


@pytest.mark.parametrize("call,expect", [("compile", "parses"), ("ast.literal_eval", "not a code sink")])
def test_non_executing_sinks_are_refused_with_a_note(calc, call, expect):
    root, d = calc
    d.sink.call = call
    ctx = plan_ctx(root, d)
    assert CodeVerifier().build_plans(ctx) == []
    assert expect in ctx.notes[0]


def test_quoted_contexts_close_the_literal(tmp_path):
    root = tmp_path / "quoted"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/q")
        def q():
            name = request.args.get("name", "x")
            return str(eval("'" + name + "'"))

        @app.route("/qq")
        def qq():
            name = request.args.get("name", "x")
            return str(eval('"hello %s"' % name))

        @app.route("/x")
        def x():
            name = request.args.get("name", "x")
            exec("v = '" + name + "'")
            return "ok"
        '''))
    (root / "requirements.txt").write_text("flask\n")
    verifier = CodeVerifier()
    # eval inside single quotes
    d1 = make_descriptor(root, "app.py", "eval(\"'\" + name", call="eval", source_name="name", route_path="/q")
    p1 = verifier.build_plans(plan_ctx(root, d1))
    arith = [p for p in p1 if p.oracle.kind == "response-contains"][0]
    v1 = request_value(arith, "name")
    result = eval("'" + v1 + "'", {"__builtins__": {}}, {})
    assert str(arith.oracle.params["product"]) in result
    # eval inside double quotes (percent formatting)
    d2 = make_descriptor(root, "app.py", "eval('\"hello %s\"' % name)", call="eval", source_name="name",
                         route_path="/qq")
    arith2 = [p for p in verifier.build_plans(plan_ctx(root, d2)) if p.oracle.kind == "response-contains"][0]
    v2 = request_value(arith2, "name")
    assert str(arith2.oracle.params["product"]) in eval('"hello %s"' % v2, {"__builtins__": {}}, {})
    # exec inside single quotes: closes the literal, runs the statement, reopens
    d3 = make_descriptor(root, "app.py", "exec(\"v = '\" + name", call="exec", source_name="name", route_path="/x")
    p3 = verifier.build_plans(plan_ctx(root, d3))
    assert [p.oracle.kind for p in p3] == ["canary-file"]
    stmt = "v = '" + request_value(p3[0], "name") + "'"
    tree = ast.parse(stmt)
    assert len(tree.body) == 3
    assert isinstance(tree.body[1], ast.Expr) and isinstance(tree.body[1].value, ast.Call)
    # the injected statement of the quoted shape still only opens/writes the marker
    consts = [n.value for n in ast.walk(tree.body[1]) if isinstance(n, ast.Constant)]
    assert p3[0].oracle.params["marker_path"] in consts


# --------------------------------------------------------------------------------------------
# evaluate: arithmetic oracle
# --------------------------------------------------------------------------------------------

@pytest.fixture()
def arith_plan(calc):
    root, d = calc
    return CodeVerifier().build_plans(plan_ctx(root, d))[0]


def test_arithmetic_positive_requires_product_and_bound_sink(arith_plan):
    product = arith_plan.oracle.params["product"]
    out = CodeVerifier().evaluate(eval_ctx(arith_plan, "result: %d" % product, observation=bound(arith_plan)))
    assert out.effect_observed and out.evidence.kind == "response-contains" and out.evidence.observed


def test_arithmetic_product_without_sink_binding_is_not_an_effect(arith_plan):
    body = "result: %d" % arith_plan.oracle.params["product"]
    out = CodeVerifier().evaluate(eval_ctx(arith_plan, body, observation=None))
    assert not out.effect_observed and "not bound" in out.evidence.detail
    obs = bound(arith_plan)
    obs.carries_canary = False
    assert not CodeVerifier().evaluate(eval_ctx(arith_plan, body, observation=obs)).effect_observed
    obs = bound(arith_plan)
    obs.matched_planned_sink = False
    assert not CodeVerifier().evaluate(eval_ctx(arith_plan, body, observation=obs)).effect_observed


def test_arithmetic_error_page_echoing_the_payload_is_not_an_effect(arith_plan):
    payload = request_value(arith_plan, "expr")
    out = CodeVerifier().evaluate(eval_ctx(arith_plan, "could not evaluate %s" % payload,
                                           observation=bound(arith_plan), status=500))
    assert not out.effect_observed


def test_arithmetic_product_embedded_in_a_longer_number_does_not_count(arith_plan):
    product = arith_plan.oracle.params["product"]
    body = "id=%d7 and 1%d" % (product, product)
    assert not CodeVerifier().evaluate(eval_ctx(arith_plan, body, observation=bound(arith_plan))).effect_observed


def test_arithmetic_status_alone_is_never_evidence(arith_plan):
    assert not CodeVerifier().evaluate(eval_ctx(arith_plan, "ok", observation=bound(arith_plan), status=200)).effect_observed
    assert not CodeVerifier().evaluate(eval_ctx(arith_plan, "", observation=bound(arith_plan), status=500)).effect_observed


def test_arithmetic_control_is_judged_on_the_oracle_alone(arith_plan):
    product = arith_plan.oracle.params["product"]
    clean = CodeVerifier().evaluate(eval_ctx(arith_plan, "result: ctl 1*2", control="negative"))
    assert not clean.effect_observed
    dirty = CodeVerifier().evaluate(eval_ctx(arith_plan, "quick: %d" % product, control="negative"))
    assert dirty.effect_observed                     # a calculator that multiplies the inert text too


# --------------------------------------------------------------------------------------------
# evaluate / precheck: marker oracle
# --------------------------------------------------------------------------------------------

@pytest.fixture()
def marker_plan(calc):
    root, d = calc
    return CodeVerifier().build_plans(plan_ctx(root, d))[1]


def test_marker_positive_negative_and_stale(marker_plan):
    verifier = CodeVerifier()
    path = marker_plan.oracle.params["marker_path"]
    token = marker_plan.oracle.params["tokens"][0]
    assert verifier.precheck(eval_ctx(marker_plan)) is None
    ok = verifier.evaluate(eval_ctx(marker_plan, files={path: token.encode()}, observation=bound(marker_plan)))
    assert ok.effect_observed and ok.evidence.kind == "canary-file"
    # absent
    assert not verifier.evaluate(eval_ctx(marker_plan, observation=bound(marker_plan))).effect_observed
    # a file at the path that does not carry THIS run's token (stale / foreign) is not evidence
    stale = verifier.evaluate(eval_ctx(marker_plan, files={path: b"pre-existing"}, observation=bound(marker_plan)))
    assert not stale.effect_observed and "did not carry" in stale.evidence.detail
    # marker without a bound observation never counts for the exploit
    assert not verifier.evaluate(eval_ctx(marker_plan, files={path: token.encode()})).effect_observed
    # precheck refuses a pre-existing marker, for the exploit and for the control
    assert "already exists" in verifier.precheck(eval_ctx(marker_plan, files={path: b"x"}))
    cpath = marker_plan.oracle.params["controls"]["negative"]["marker_path"]
    assert "already exists" in verifier.precheck(eval_ctx(marker_plan, files={cpath: b"x"}, control="negative"))


def test_marker_control_sees_its_own_marker_only(marker_plan):
    verifier = CodeVerifier()
    cpath = marker_plan.oracle.params["controls"]["negative"]["marker_path"]
    ctoken = marker_plan.oracle.params["controls"]["negative"]["tokens"][0]
    # the exploit marker existing does not make the control fail ...
    path = marker_plan.oracle.params["marker_path"]
    other = verifier.evaluate(eval_ctx(marker_plan, files={path: b"x"}, control="negative"))
    assert not other.effect_observed
    # ... the control's own marker does
    own = verifier.evaluate(eval_ctx(marker_plan, files={cpath: ctoken.encode()}, control="negative"))
    assert own.effect_observed


def test_evaluate_without_recorded_values_is_negative(marker_plan):
    marker_plan.oracle.params.pop("marker_path")
    assert not CodeVerifier().evaluate(eval_ctx(marker_plan)).effect_observed


# --------------------------------------------------------------------------------------------
# replay: rebind_plan re-mints tokens/paths; the plan stays self-consistent
# --------------------------------------------------------------------------------------------

def test_rebound_arithmetic_plan_stays_consistent(arith_plan):
    old = arith_plan.oracle.params["tokens"][0]
    new = "pysreplay0123456789"
    rebound = rebind_plan(arith_plan, [(old, new)])
    value = request_value(rebound, "expr")
    assert new in value and old not in value
    assert eval(value, {"__builtins__": {}}, {}) == rebound.oracle.params["product"]
    out = CodeVerifier().evaluate(eval_ctx(rebound, "r=%d" % rebound.oracle.params["product"],
                                           observation=bound(rebound)))
    assert out.effect_observed


def test_rebound_marker_plan_moves_payload_and_oracle_together(marker_plan):
    params = marker_plan.oracle.params
    old = params["tokens"][0]
    new = "pysreplay0123456789"
    rebound = rebind_plan(marker_plan, [(old, new), (CANARY_DIR, "/other/canary")])
    new_path = rebound.oracle.params["marker_path"]
    assert new_path == "/other/canary/%s_code.txt" % new
    assert new_path in request_value(rebound, "expr")
    ok = CodeVerifier().evaluate(eval_ctx(rebound, files={new_path: new.encode()}, observation=bound(rebound)))
    assert ok.effect_observed
