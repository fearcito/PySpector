"""SSTI family verifier: engine detection, template-state scan, per-engine payloads (rendered with the REAL engines
where installed), harmlessness, controls, ``evaluate`` positives/negatives and replay consistency.  Offline."""
from __future__ import annotations

import re
import shutil
import textwrap
from pathlib import Path
from typing import List, Optional

import jinja2
import pytest

from pyspector.findings.model import (
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters.flask import ADAPTER
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.ssti import (
    SstiVerifier,
    TemplateShape,
    arithmetic_tag,
    detect_engine,
    render_control,
    render_legit,
    render_payload,
    ssti_shapes,
    template_state,
)
from pyspector.verify.models import ExploitPlan, ProbeObservation
from pyspector.verify.oracle.canary import CanaryFactory, NumericOperands
from pyspector.verify.planning import rebind_plan, sink_target_for
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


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
    raise AssertionError(snippet)


def make_descriptor(root: Path, rel: str, snippet: str, *, source_name: str, route_path: str, location: str = "query",
                    methods: Optional[List[str]] = None, call: str = "render_template_string") -> FindingDescriptor:
    line = line_of(root, rel, snippet)
    text = (root / rel).read_text().splitlines()[line - 1]
    return FindingDescriptor(
        finding_id="pys1-" + "d" * 16, fingerprint="f" * 40, rule_id="SSTI001", family="ssti",
        sink_family="render-template-string", classification="causal", verifier="ssti",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line, col=text.index(call.split(".")[-1])),
                      argument=ArgumentInfo(index=0, expression=source_name)),
        file_path=rel, line_number=line, code=snippet, request_encoding=location,
        source=SourceInfo(expression="request.%s.get('%s')" % ("form" if location == "form" else "args", source_name),
                          kind="http-%s" % location, name=source_name),
        required_inputs=[InputSpec(name=source_name, location=location, role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route_path, methods=methods or ["GET"])))


def plan_ctx(root: Path, descriptor: FindingDescriptor, *, seed: int = 3, recipe: Optional[RequestRecipe] = None,
             limit: int = 8) -> PlanContext:
    app = ADAPTER.discover(root, ADAPTER.detect_all(root)[0])
    route = ADAPTER.resolve_route(app, descriptor)
    assert route is not None
    return PlanContext(descriptor=descriptor, app=app, route=route, adapter=ADAPTER,
                       canary_factory=CanaryFactory(seed=seed), canary_dir="/canary", oracle_url="http://127.0.0.1:9",
                       sink=sink_target_for(descriptor), recipe=recipe or RequestRecipe(), limit=limit,
                       project_root=root)


def slot_value(req, name: str) -> str:
    if req.json is not None:
        return str(req.json[name])
    if req.form is not None:
        return req.form[name][0]
    return req.query[name][0]


class FakeRun(RunningApp):
    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def request(self, spec):
        return HttpResult(status=200)

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return False

    def read_file(self, path):
        return None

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


def bound(plan: ExploitPlan) -> ProbeObservation:
    return ProbeObservation(sink_id=plan.sink.sink_id, file=plan.sink.file, line=plan.sink.line, call=plan.sink.call,
                            matched_planned_sink=True, carries_canary=True)


def eval_ctx(plan: ExploitPlan, body: str, *, observation: Optional[ProbeObservation] = None,
             control: Optional[str] = None, status: int = 200) -> EvalContext:
    ctl = [c for c in plan.controls if c.name == control][0] if control else None
    return EvalContext(plan=plan, responses=[HttpResult(status=status, body=body.encode())], run=FakeRun(),
                       observation=observation, control=ctl)


@pytest.fixture()
def direct(tmp_path):
    root = fixture(tmp_path, "ssti_direct")
    return root, make_descriptor(root, "app.py", "return render_template_string(tpl)", source_name="tpl",
                                 route_path="/render")


@pytest.fixture()
def plan(direct) -> ExploitPlan:
    root, d = direct
    return SstiVerifier().build_plans(plan_ctx(root, d))[0]


# --------------------------------------------------------------------------------------------
# registry / engine detection / template state
# --------------------------------------------------------------------------------------------

def test_verifier_is_registered():
    families_base.reset_registry()
    assert isinstance(families_base.get_verifier("ssti"), SstiVerifier)
    assert "ssti" not in families_base.registry_errors()


def _desc(call: str) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "a" * 16, fingerprint="f", rule_id="SSTI001", family="ssti",
        sink_family="render-template-string", classification="causal",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=1)), file_path="app.py", line_number=1)


@pytest.mark.parametrize("call,source,engine", [
    ("render_template_string", "", "jinja2"),
    ("flask.render_template_string", "import flask", "jinja2"),
    ("jinja2.Template", "import jinja2", "jinja2"),
    ("env.from_string", "from jinja2 import Environment", "jinja2"),
    ("Template", "from django.template import Template", "django"),
    ("engines['django'].from_string", "from django.template import engines", "django"),
    ("Template", "from mako.template import Template", "mako"),
    ("Template", "from tornado.template import Template", "tornado"),
    ("Template", "from string import Template", "inert"),
    ("Template", "import string\nx = string.Template('$a')", "inert"),
    ("Template", "from string import Template\nfrom jinja2 import Environment", "jinja2"),
])
def test_detect_engine(call, source, engine):
    assert detect_engine(_desc(call), source) == engine


@pytest.mark.parametrize("prefix,engine,state", [
    ("", "jinja2", "text"),
    ("<h1>Hello ", "jinja2", "text"),
    ("<h1>{{ ", "jinja2", "expr"),
    ("{{ a }} and {{ ", "jinja2", "expr"),
    ("{{ a }} and ", "jinja2", "text"),
    ("{% set x = ", "jinja2", "stmt"),
    ("{% if a %}x{% endif %} ", "jinja2", "text"),
    ("{# note ", "jinja2", "comment"),
    ("hi ${", "mako", "expr"),
    ("hi ${a} ", "mako", "text"),
])
def test_template_state(prefix, engine, state):
    assert template_state(prefix, engine) == state


@pytest.mark.parametrize("engine,state,ok", [
    ("jinja2", "text", True), ("jinja2", "expr", True), ("jinja2", "stmt", True), ("mako", "expr", True),
    ("django", "text", True), ("django", "expr", False), ("django", "stmt", False), ("mako", "stmt", False),
    ("jinja2", "comment", False), ("inert", "text", False),
])
def test_ssti_shapes_support_matrix(engine, state, ok):
    shapes, refusal = ssti_shapes(engine, state)
    assert bool(shapes) is ok and bool(refusal) is (not ok)


# --------------------------------------------------------------------------------------------
# payloads rendered by the real engines
# --------------------------------------------------------------------------------------------

OPS = NumericOperands(4217, 9973)
TOKEN = "pysabcdef0123456789"


def test_jinja2_text_expr_and_stmt_shapes_render_the_product():
    product = str(OPS.product)
    text = render_payload(TemplateShape("text", "adjacent", ""), "jinja2", TOKEN, OPS)
    assert jinja2.Template("<h1>Hello " + text + "</h1>").render() == "<h1>Hello %s%s</h1>" % (TOKEN, product)
    expr = render_payload(TemplateShape("expr", "standalone", ""), "jinja2", TOKEN, OPS)
    assert jinja2.Template("<p>{{ " + expr + " }}</p>").render() == "<p>%s</p>" % product
    stmt = render_payload(TemplateShape("stmt", "adjacent", ""), "jinja2", TOKEN, OPS)
    assert jinja2.Template("A{% " + stmt + " %}B").render() == "A%s%sB" % (TOKEN, product)


def test_jinja2_controls_render_literally_and_legit_renders():
    for shape, prefix, suffix in (("text", "<b>", "</b>"), ("expr", "{{ ", " }}"), ("stmt", "{% ", " %}")):
        s = TemplateShape(shape, "adjacent" if shape != "expr" else "standalone", "")
        out = jinja2.Template(prefix + render_control(s, TOKEN, OPS) + suffix).render()
        assert str(OPS.product) not in out
        assert jinja2.Template(prefix + render_legit(s) + suffix).render() is not None
    text_out = jinja2.Template(render_control(TemplateShape("text", "adjacent", ""), TOKEN, OPS)).render()
    assert text_out == "%s{ %d*%d }" % (TOKEN, OPS.a, OPS.b)


def test_django_widthratio_payload_renders_the_product():
    django_template = pytest.importorskip("django.template")
    engine = django_template.Engine()
    src = render_payload(TemplateShape("text", "adjacent", ""), "django", TOKEN, OPS)
    assert engine.from_string(src).render(django_template.Context({})) == "%s%d" % (TOKEN, OPS.product)
    out = engine.from_string(render_control(TemplateShape("text", "adjacent", ""), TOKEN, OPS)).render(
        django_template.Context({}))
    assert str(OPS.product) not in out


def test_mako_and_tornado_syntax_strings():
    assert arithmetic_tag("mako", 3, 5) == "${3*5}"
    assert arithmetic_tag("tornado", 3, 5) == "{{3*5}}"
    assert arithmetic_tag("django", 3, 5) == "{% widthratio 3 1 5 %}"
    mako = pytest.importorskip("mako.template")
    assert mako.Template("x" + arithmetic_tag("mako", 3, 5)).render() == "x15"


# --------------------------------------------------------------------------------------------
# build_plans
# --------------------------------------------------------------------------------------------

def test_direct_plan_shape_and_harmlessness(plan):
    value = slot_value(plan.request, "tpl")
    params = plan.oracle.params
    token = params["tokens"][0]
    assert plan.verifier == "ssti" and plan.family == "ssti" and plan.oracle.kind == "response-contains"
    assert value == "%s{{%d*%d}}" % (token, *params["operands"])
    assert str(params["product"]) not in value
    assert jinja2.Template(value).render() == "%s%d" % (token, params["product"])
    # nothing but the token and one multiplication: no object traversal, no calls, no statements
    assert not re.search(r"__|\bimport\b|\bconfig\b|\bself\b|\bcycler\b|\bos\b|\(|\.|\{%", value)
    assert params["engine"] == "jinja2" and params["expect"] == "adjacent"


def test_controls_use_same_operands_with_syntax_defeated(plan):
    neg = [c for c in plan.controls if c.kind == "negative"][0]
    legit = [c for c in plan.controls if c.kind == "legitimate"][0]
    a, b = plan.oracle.params["operands"]
    value = slot_value(neg.request, "tpl")
    ctoken = plan.oracle.params["controls"]["negative"]["tokens"][0]
    assert value == "%s{ %d*%d }" % (ctoken, a, b)
    assert jinja2.Template(value).render() == value                 # single braces are literal text
    assert slot_value(legit.request, "tpl") == "hello"
    assert ctoken != plan.oracle.params["tokens"][0]


def test_form_variant_for_post_route(tmp_path):
    root = fixture(tmp_path, "ssti_concat")
    d = make_descriptor(root, "app.py", "return render_template_string(page", source_name="name",
                        route_path="/greet", location="form", methods=["POST"])
    plans = SstiVerifier().build_plans(plan_ctx(root, d))
    assert plans and plans[0].request.encoding == "form" and plans[0].request.method == "POST"


def test_template_state_drives_the_shape(tmp_path):
    root = tmp_path / "st"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, render_template_string, request
        app = Flask(__name__)

        @app.route("/e")
        def e():
            name = request.args.get("name", "x")
            return render_template_string("<p>{{ " + name + " }}</p>")

        @app.route("/s")
        def s():
            name = request.args.get("name", "x")
            return render_template_string("{% " + name + " %}")

        @app.route("/c")
        def c():
            name = request.args.get("name", "x")
            return render_template_string("{# " + name + " #}")
        '''))
    (root / "requirements.txt").write_text("flask\n")
    verifier = SstiVerifier()
    de = make_descriptor(root, "app.py", '"<p>{{ " + name', source_name="name", route_path="/e")
    pe = verifier.build_plans(plan_ctx(root, de))
    assert pe and pe[0].oracle.params["expect"] == "standalone"
    assert jinja2.Template("<p>{{ " + slot_value(pe[0].request, "name") + " }}</p>").render() == \
        "<p>%d</p>" % pe[0].oracle.params["product"]
    ds = make_descriptor(root, "app.py", '"{% " + name', source_name="name", route_path="/s")
    ps = verifier.build_plans(plan_ctx(root, ds))
    assert ps and ps[0].shape["payload"] == "jinja2-stmt"
    dc = make_descriptor(root, "app.py", '"{# " + name', source_name="name", route_path="/c")
    ctx = plan_ctx(root, dc)
    assert verifier.build_plans(ctx) == [] and "comment" in ctx.notes[0]


def test_string_template_is_refused(tmp_path):
    root = tmp_path / "inert"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from string import Template
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/t")
        def t():
            tpl = request.args.get("tpl", "x")
            return Template(tpl).safe_substitute(a="b")
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", "Template(tpl)", source_name="tpl", route_path="/t", call="Template")
    ctx = plan_ctx(root, d)
    assert SstiVerifier().build_plans(ctx) == []
    assert "never evaluates" in ctx.notes[0]


def test_values_fresh_limit_and_registered(direct):
    root, d = direct
    ctx = plan_ctx(root, d)
    plans = SstiVerifier().build_plans(ctx)
    tokens = plans[0].oracle.params["tokens"]
    assert all(t in ctx.canary_factory.issued for t in tokens)
    other = SstiVerifier().build_plans(plan_ctx(root, d, seed=11))[0]
    assert set(tokens).isdisjoint(other.oracle.params["tokens"])
    assert other.oracle.params["operands"] != plans[0].oracle.params["operands"]
    assert len(SstiVerifier().build_plans(plan_ctx(root, d, limit=1))) == 1


# --------------------------------------------------------------------------------------------
# evaluate
# --------------------------------------------------------------------------------------------

def test_positive_needs_token_adjacent_product_and_bound_sink(plan):
    token, product = plan.oracle.params["tokens"][0], plan.oracle.params["product"]
    ok = SstiVerifier().evaluate(eval_ctx(plan, "<p>%s%d</p>" % (token, product), observation=bound(plan)))
    assert ok.effect_observed and ok.evidence.kind == "response-contains"
    # product alone (not adjacent to this run's token) is not enough in text state
    assert not SstiVerifier().evaluate(eval_ctx(plan, "<p>%d</p>" % product, observation=bound(plan))).effect_observed
    # a product that is the tail of a longer number is not the product
    assert not SstiVerifier().evaluate(eval_ctx(plan, "%s%d9" % (token, product), observation=bound(plan))).effect_observed


def test_unbound_or_wrongly_bound_observation_is_not_an_effect(plan):
    token, product = plan.oracle.params["tokens"][0], plan.oracle.params["product"]
    body = "%s%d" % (token, product)
    assert not SstiVerifier().evaluate(eval_ctx(plan, body, observation=None)).effect_observed
    for field in ("matched_planned_sink", "carries_canary"):
        obs = bound(plan)
        setattr(obs, field, False)
        assert not SstiVerifier().evaluate(eval_ctx(plan, body, observation=obs)).effect_observed


def test_error_page_and_unevaluated_echo_are_not_effects(plan):
    payload = slot_value(plan.request, "tpl")
    for status in (200, 400, 500):
        out = SstiVerifier().evaluate(eval_ctx(plan, "template not rendered: " + payload, observation=bound(plan),
                                               status=status))
        assert not out.effect_observed
    assert not SstiVerifier().evaluate(eval_ctx(plan, "", observation=bound(plan), status=500)).effect_observed


def test_a_calculator_page_fails_the_control(plan):
    ctoken = plan.oracle.params["controls"]["negative"]["tokens"][0]
    product = plan.oracle.params["product"]
    inert = SstiVerifier().evaluate(eval_ctx(plan, "%s{ 1*2 }" % ctoken, control="negative"))
    assert not inert.effect_observed
    calc = SstiVerifier().evaluate(eval_ctx(plan, "%s%d" % (ctoken, product), control="negative"))
    assert calc.effect_observed        # the engine marks the control as having produced the effect


def test_expression_state_uses_the_standalone_product(tmp_path):
    root = tmp_path / "ex"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, render_template_string, request
        app = Flask(__name__)

        @app.route("/e")
        def e():
            name = request.args.get("name", "x")
            return render_template_string("<p>{{ " + name + " }}</p>")
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", '"<p>{{ " + name', source_name="name", route_path="/e")
    plan = SstiVerifier().build_plans(plan_ctx(root, d))[0]
    product = plan.oracle.params["product"]
    assert SstiVerifier().evaluate(eval_ctx(plan, "<p>%d</p>" % product, observation=bound(plan))).effect_observed
    assert not SstiVerifier().evaluate(eval_ctx(plan, "<p>1</p>", observation=bound(plan))).effect_observed


def test_no_recorded_values_is_negative(plan):
    plan.oracle.params.pop("product")
    assert not SstiVerifier().evaluate(eval_ctx(plan, "x")).effect_observed


# --------------------------------------------------------------------------------------------
# replay
# --------------------------------------------------------------------------------------------

def test_rebound_plan_is_self_consistent(plan):
    old = plan.oracle.params["tokens"][0]
    new = "pysreplay0123456789"
    rebound = rebind_plan(plan, [(old, new)])
    value = slot_value(rebound.request, "tpl")
    assert jinja2.Template(value).render() == "%s%d" % (new, rebound.oracle.params["product"])
    out = SstiVerifier().evaluate(eval_ctx(rebound, "%s%d" % (new, rebound.oracle.params["product"]),
                                           observation=bound(rebound)))
    assert out.effect_observed
    # the stale token no longer satisfies the oracle
    assert not SstiVerifier().evaluate(eval_ctx(rebound, "%s%d" % (old, rebound.oracle.params["product"]),
                                                observation=bound(rebound))).effect_observed
