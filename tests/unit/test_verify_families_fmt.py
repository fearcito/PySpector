"""Unsafe-format family verifier: sink analysis (format / format_map / replace>format / replace>template /
refusals), the padded-attribute payload (evaluated with real ``str.format``), controls, ``evaluate`` positives and
negatives and replay consistency.  Offline."""
from __future__ import annotations

import ast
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
from pyspector.verify.families.code import locate_site
from pyspector.verify.families.fmt import (
    FmtVerifier,
    downstream_consumer,
    escaped_payload,
    expected_layout,
    fmt_shapes,
    fmt_sink_kind,
    format_payload,
    format_refs,
    has_auto_numbering,
    layout_width,
)
from pyspector.verify.models import ExploitPlan, ProbeObservation
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.planning import rebind_plan, sink_target_for
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"
TOKEN = "pys0123456789abcdef"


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


def make_descriptor(root: Path, rel: str, snippet: str, *, call: str, source_name: str, route_path: str,
                    arg_index: Optional[int] = None, receiver: bool = False, rule: str = "FORMAT864",
                    sink_family: str = "str-format", location: str = "query",
                    methods: Optional[List[str]] = None) -> FindingDescriptor:
    line = line_of(root, rel, snippet)
    text = (root / rel).read_text().splitlines()[line - 1]
    return FindingDescriptor(
        finding_id="pys1-" + "e" * 16, fingerprint="f" * 40, rule_id=rule, family="unsafe-format",
        sink_family=sink_family, classification="causal", verifier="fmt",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line, col=text.index(call.split(".")[0])),
                      argument=ArgumentInfo(index=arg_index, expression=source_name, receiver=receiver)),
        file_path=rel, line_number=line, code=snippet, request_encoding=location,
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind="http-%s" % location,
                          name=source_name),
        required_inputs=[InputSpec(name=source_name, location=location, role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route_path, methods=methods or ["GET"])))


def plan_ctx(root: Path, descriptor: FindingDescriptor, *, seed: int = 5, limit: int = 8) -> PlanContext:
    app = ADAPTER.discover(root, ADAPTER.detect_all(root)[0])
    route = ADAPTER.resolve_route(app, descriptor)
    assert route is not None
    return PlanContext(descriptor=descriptor, app=app, route=route, adapter=ADAPTER,
                       canary_factory=CanaryFactory(seed=seed), canary_dir="/canary", oracle_url="http://127.0.0.1:9",
                       sink=sink_target_for(descriptor), recipe=RequestRecipe(), limit=limit, project_root=root)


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


class User:
    def __init__(self, name):
        self.name = name


@pytest.fixture()
def banner(tmp_path):
    root = fixture(tmp_path, "fmt_format_direct")
    d = make_descriptor(root, "app.py", "return template.format(user=user)", call="template.format",
                        source_name="template", route_path="/banner", receiver=True)
    return root, d


@pytest.fixture()
def replace_format(tmp_path):
    root = fixture(tmp_path, "fmt_replace_format")
    d = make_descriptor(root, "app.py", 'PAGE.replace("@@BODY@@", body)', call="PAGE.replace", source_name="body",
                        route_path="/page", arg_index=1, rule="REPLACE879", sink_family="str-replace",
                        location="form", methods=["POST"])
    return root, d


@pytest.fixture()
def plan(banner) -> ExploitPlan:
    root, d = banner
    return FmtVerifier().build_plans(plan_ctx(root, d))[0]


# --------------------------------------------------------------------------------------------
# registry and pure helpers
# --------------------------------------------------------------------------------------------

def test_verifier_is_registered():
    families_base.reset_registry()
    assert isinstance(families_base.get_verifier("fmt"), FmtVerifier)
    assert "fmt" not in families_base.registry_errors()


@pytest.mark.parametrize("call,kind", [
    ("template.format", "format"), ("format", "format"), ("fmt.format_map", "format"), ("PAGE.replace", "replace"),
    ("text.translate", "translate"), ("os.system", "unknown"),
])
def test_fmt_sink_kind(call, kind):
    assert fmt_sink_kind(call) == kind


def test_layout_width_range_and_determinism():
    widths = {layout_width("pys%02x00000000000000" % i) for i in range(256)}
    assert min(widths) >= 31 and max(widths) <= 70
    assert layout_width(TOKEN) == layout_width(TOKEN)


def test_expected_layout_matches_python_centering_exactly():
    for name in ("User", "str", "SiteConfiguration", "a"):
        for width in (31, 37, 70):
            text = "<p>%s%s</p>" % (TOKEN, format(name, "*^%d" % width))
            assert expected_layout(text, TOKEN, width) == name


@pytest.mark.parametrize("body", [
    "%s{0.__class__.__name__:*^37}" % TOKEN,                  # unevaluated echo
    "%s{0.__class__.__name__:*^37}" % TOKEN.replace("0", "1"),  # wrong token
    "%sUser" % TOKEN,                                           # evaluated without the padding spec
    "%s%s" % (TOKEN, format("User", "*^36")),                  # wrong width
    "%s%s" % (TOKEN, "*" * 37),                                 # no identifier
    "%s%s" % (TOKEN, "*User" + "*" * 32),                       # asymmetric padding
    "%s%%7B0.__class__.__name__%%7D" % TOKEN,                   # url-encoded echo
])
def test_expected_layout_rejects_non_evaluated_text(body):
    assert expected_layout(body, TOKEN, 37) is None


def test_payload_evaluates_with_real_str_format_and_control_does_not():
    value = format_payload(TOKEN, "user", 37)
    out = value.format(user=User("alice"))
    assert expected_layout(out, TOKEN, 37) == "User"
    out0 = format_payload(TOKEN, "0", 41).format(User("bob"))
    assert expected_layout(out0, TOKEN, 41) == "User"
    control = escaped_payload(TOKEN, "user", 37).format(user=User("alice"))
    assert control == "%s{user.__class__.__name__:*^37}" % TOKEN
    assert expected_layout(control, TOKEN, 37) is None


@pytest.mark.parametrize("text,auto", [("Hello", False), ("Hello {name}", False), ("{0} and {1}", False),
                                       ("Hello {}", True), ("{:>10}", True), ("{.attr}", True), ("{[0]}", True),
                                       ("a {", False)])
def test_has_auto_numbering(text, auto):
    assert has_auto_numbering(text) is auto


def _calls(source: str):
    tree = ast.parse(textwrap.dedent(source))
    return tree, [n for n in ast.walk(tree) if isinstance(n, ast.Call)]


def test_format_refs_positional_keyword_and_map():
    tree, calls = _calls("""
        def h(t, u, ctx):
            t.format(u)
            t.format(user=u)
            t.format(u, user=u)
            t.format(**ctx)
            t.format_map({"a": 1, "b": 2})
            t.format_map(dict(x=1))
            str.format(t, u)
        """)
    by_line = {c.lineno: c for c in calls if isinstance(c.func, ast.Attribute)}
    func = tree.body[0]
    assert format_refs(by_line[3], func) == ["0"]
    assert format_refs(by_line[4], func) == ["user"]
    assert format_refs(by_line[5], func) == ["0", "user"]
    assert format_refs(by_line[6], func) == []
    assert format_refs(by_line[7], func) == ["a"]
    assert format_refs(by_line[8], func) == ["x"]
    assert format_refs(by_line[9], func, template_is_arg0=True) == ["0"]


# --------------------------------------------------------------------------------------------
# build_plans: format
# --------------------------------------------------------------------------------------------

def test_format_plan_payload_controls_and_harmlessness(plan):
    params = plan.oracle.params
    token, ctoken, width = params["tokens"][0], params["controls"]["negative"]["tokens"][0], params["width"]
    value = slot_value(plan.request, "template")
    assert plan.verifier == "fmt" and plan.family == "unsafe-format" and plan.oracle.kind == "response-contains"
    assert value == "%s{user.__class__.__name__:*^%d}" % (token, width)
    assert expected_layout(value.format(user=User("alice")), token, width) == "User"
    # only a class NAME of an object in scope is read: no globals/subscripts/calls/other attributes
    assert not re.search(r"__(init|globals|dict|subclasses|mro|bases|builtins)__|\[|\(|\bconfig\b", value)
    neg = [c for c in plan.controls if c.kind == "negative"][0]
    assert slot_value(neg.request, "template") == "%s{{user.__class__.__name__:*^%d}}" % (ctoken, width)
    assert slot_value([c for c in plan.controls if c.kind == "legitimate"][0].request, "template") == "hello"
    assert params["mode"] == "layout" and ctoken != token


def test_format_plans_cover_positional_and_keyword_objects(tmp_path):
    root = tmp_path / "multi"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/m")
        def m():
            template = request.args.get("template", "x")
            return template.format(request, site=app)
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", "template.format(request, site=app)", call="template.format",
                        source_name="template", route_path="/m", receiver=True)
    plans = FmtVerifier().build_plans(plan_ctx(root, d))
    assert [p.oracle.params["ref"] for p in plans] == ["0", "site"]
    assert len({p.oracle.params["tokens"][0] for p in plans}) == 2


def test_auto_numbering_in_the_template_is_refused(tmp_path):
    root = tmp_path / "auto"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/a")
        def a():
            name = request.args.get("name", "x")
            return ("{} says " + name).format("bob")
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", '("{} says " + name).format("bob")', call="format", source_name="name",
                        route_path="/a", receiver=True)
    ctx = plan_ctx(root, d)
    assert FmtVerifier().build_plans(ctx) == [] and "automatic" in ctx.notes[0]


def test_format_without_objects_in_scope_is_refused(tmp_path):
    root = tmp_path / "noobj"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/n")
        def n():
            t = request.args.get("t", "x")
            return t.format()
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", "t.format()", call="t.format", source_name="t", route_path="/n", receiver=True)
    ctx = plan_ctx(root, d)
    assert FmtVerifier().build_plans(ctx) == [] and "no object in scope" in ctx.notes[0]


# --------------------------------------------------------------------------------------------
# build_plans: replace / translate
# --------------------------------------------------------------------------------------------

def test_replace_replacement_with_downstream_format_is_planned(replace_format):
    root, d = replace_format
    plans = FmtVerifier().build_plans(plan_ctx(root, d))
    assert plans and plans[0].oracle.params["ref"] == "title" and plans[0].request.encoding == "form"
    assert plans[0].sink.argument_index == 1
    value = slot_value(plans[0].request, "body")
    page = "<h1>{title}</h1><div>%s</div>" % value
    params = plans[0].oracle.params
    out = page.format(title="T", site=User("x"))                 # a str object in scope: class name 'str'
    assert expected_layout(out, params["tokens"][0], params["width"]) == "str"
    out2 = page.format(title=User("x"))
    assert expected_layout(out2, params["tokens"][0], params["width"]) == "User"


def test_replace_search_string_and_translate_are_refused(replace_format):
    root, d = replace_format
    d.sink.argument.index = 0
    ctx = plan_ctx(root, d)
    assert FmtVerifier().build_plans(ctx) == [] and "search string" in ctx.notes[0]
    d.sink.argument.index = 0
    d.sink.call = "body.translate"
    d.rule_id = "TRANSLATE912"
    ctx = plan_ctx(root, d)
    assert FmtVerifier().build_plans(ctx) == [] and "table" in ctx.notes[0]


def test_replace_without_template_consumer_is_refused(tmp_path):
    root = tmp_path / "reflect"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request
        app = Flask(__name__)
        PAGE = "<p>@@X@@</p>"

        @app.route("/r")
        def r():
            body = request.args.get("body", "x")
            return PAGE.replace("@@X@@", body)
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", 'PAGE.replace("@@X@@", body)', call="PAGE.replace", source_name="body",
                        route_path="/r", arg_index=1, rule="REPLACE879", sink_family="str-replace")
    ctx = plan_ctx(root, d)
    assert FmtVerifier().build_plans(ctx) == [] and "only reflected" in ctx.notes[0]


def test_replace_with_template_consumer_uses_arithmetic(tmp_path):
    root = tmp_path / "jinja"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, render_template_string, request
        app = Flask(__name__)
        PAGE = "<p>@@X@@</p>"

        @app.route("/r")
        def r():
            body = request.args.get("body", "x")
            page = PAGE.replace("@@X@@", body)
            return render_template_string(page)
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", 'PAGE.replace("@@X@@", body)', call="PAGE.replace", source_name="body",
                        route_path="/r", arg_index=1, rule="REPLACE879", sink_family="str-replace")
    plans = FmtVerifier().build_plans(plan_ctx(root, d))
    assert plans and plans[0].oracle.params["mode"] == "arith"
    value = slot_value(plans[0].request, "body")
    params = plans[0].oracle.params
    assert jinja2.Template("<p>" + value + "</p>").render() == "<p>%s%d</p>" % (params["tokens"][0], params["product"])


def test_downstream_chain_call_is_found(tmp_path):
    root = tmp_path / "chain"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/c")
        def c():
            body = request.args.get("body", "x")
            return "<p>@@X@@ {u}</p>".replace("@@X@@", body).format(u=app)
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", '.replace("@@X@@", body)', call="replace", source_name="body",
                        route_path="/c", arg_index=1, rule="REPLACE879", sink_family="str-replace")
    site = locate_site(d, (root / "app.py").read_text())
    kind, call = downstream_consumer(site)
    assert kind == "format" and call.func.attr == "format"
    shapes, refusal = fmt_shapes(d, site)
    assert not refusal and shapes[0].ref == "u"


# --------------------------------------------------------------------------------------------
# evaluate
# --------------------------------------------------------------------------------------------

def _rendered(plan: ExploitPlan, name: str = "User") -> str:
    p = plan.oracle.params
    return "<p>%s%s</p>" % (p["tokens"][0], format(name, "*^%d" % p["width"]))


def test_positive_requires_layout_and_bound_sink(plan):
    out = FmtVerifier().evaluate(eval_ctx(plan, _rendered(plan), observation=bound(plan)))
    assert out.effect_observed and out.evidence.data["attribute"] == "User"
    assert not FmtVerifier().evaluate(eval_ctx(plan, _rendered(plan), observation=None)).effect_observed
    for field in ("matched_planned_sink", "carries_canary"):
        obs = bound(plan)
        setattr(obs, field, False)
        assert not FmtVerifier().evaluate(eval_ctx(plan, _rendered(plan), observation=obs)).effect_observed


def test_echo_error_page_and_escaped_braces_are_not_effects(plan):
    payload = slot_value(plan.request, "template")
    for status in (200, 500):
        assert not FmtVerifier().evaluate(
            eval_ctx(plan, "templates disabled: " + payload, observation=bound(plan), status=status)).effect_observed
    p = plan.oracle.params
    assert not FmtVerifier().evaluate(eval_ctx(
        plan, "%s{user.__class__.__name__:*^%d}" % (p["tokens"][0], p["width"]), observation=bound(plan))).effect_observed
    assert not FmtVerifier().evaluate(eval_ctx(plan, "", observation=bound(plan), status=500)).effect_observed


def test_control_effect_means_evaluation_of_the_escaped_text(plan):
    c = plan.oracle.params["controls"]["negative"]
    literal = "%s{user.__class__.__name__:*^%d}" % (c["tokens"][0], c["width"])
    assert not FmtVerifier().evaluate(eval_ctx(plan, literal, control="negative")).effect_observed
    evaluated = "%s%s" % (c["tokens"][0], format("User", "*^%d" % c["width"]))      # a double-evaluating app
    assert FmtVerifier().evaluate(eval_ctx(plan, evaluated, control="negative")).effect_observed


def test_arith_mode_evaluate(tmp_path):
    root = tmp_path / "jinja"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, render_template_string, request
        app = Flask(__name__)

        @app.route("/r")
        def r():
            body = request.args.get("body", "x")
            page = "<p>@@X@@</p>".replace("@@X@@", body)
            return render_template_string(page)
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", '.replace("@@X@@", body)', call="replace", source_name="body",
                        route_path="/r", arg_index=1, rule="REPLACE879", sink_family="str-replace")
    plan = FmtVerifier().build_plans(plan_ctx(root, d))[0]
    p = plan.oracle.params
    good = "<p>%s%d</p>" % (p["tokens"][0], p["product"])
    assert FmtVerifier().evaluate(eval_ctx(plan, good, observation=bound(plan))).effect_observed
    assert not FmtVerifier().evaluate(eval_ctx(plan, good, observation=None)).effect_observed
    assert not FmtVerifier().evaluate(eval_ctx(plan, "<p>%d</p>" % p["product"], observation=bound(plan))).effect_observed
    assert not FmtVerifier().evaluate(eval_ctx(plan, slot_value(plan.request, "body"), observation=bound(plan))).effect_observed


def test_missing_token_is_negative(plan):
    plan.oracle.params["tokens"] = []
    assert not FmtVerifier().evaluate(eval_ctx(plan, "x")).effect_observed


# --------------------------------------------------------------------------------------------
# replay
# --------------------------------------------------------------------------------------------

def test_rebound_plan_is_self_consistent(plan):
    old = plan.oracle.params["tokens"][0]
    new = "pysreplay0123456789"
    rebound = rebind_plan(plan, [(old, new)])
    p = rebound.oracle.params
    value = slot_value(rebound.request, "template")
    assert value.startswith(new) and p["width"] == plan.oracle.params["width"]
    body = value.format(user=User("alice"))
    assert FmtVerifier().evaluate(eval_ctx(rebound, body, observation=bound(rebound))).effect_observed
    assert not FmtVerifier().evaluate(eval_ctx(rebound, _rendered(plan), observation=bound(rebound))).effect_observed
