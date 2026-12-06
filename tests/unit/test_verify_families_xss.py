"""XSS family verifier: HTML context scanner, payload shapes (harmlessness), static slot analysis on the fixture
apps, prefilter (html.parser), plan generation (reflected / stored / recipe preference), ``evaluate`` with a
``FakeBrowser`` (executed / not executed / wrong token / escaped / CSP / unavailable / error / unreachable),
controls, precheck (stale canary, context probe) and replay consistency.  Offline; no Playwright."""
from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest

from pyspector.findings.model import (
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters.flask import ADAPTER
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.xss import (
    SHAPES,
    VERIFIER,
    HtmlContext,
    XssEvalOutcome,
    XssVerifier,
    analyze_slot,
    call_regex,
    csp_effect,
    is_html_content_type,
    js_state,
    prefilter_html,
    probe_contexts,
    scan_context,
    shape_order,
    sink_kind,
    template_contexts,
    use_browser,
)
from pyspector.verify.models import ExploitPlan, ProbeObservation, RequestSpec
from pyspector.verify.oracle.browser import FakeBrowser, payload_call
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.planning import rebind_plan, sink_target_for
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def fixture(tmp_path: Path, name: str) -> Path:
    n = 0
    while (tmp_path / ("f%d" % n) / name).exists():
        n += 1
    dest = tmp_path / ("f%d" % n) / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def line_of(root: Path, rel: str, snippet: str) -> int:
    for i, text in enumerate((root / rel).read_text().splitlines(), 1):
        if snippet in text:
            return i
    raise AssertionError(snippet)


def make_descriptor(root: Path, snippet: str, *, source_name: str, route_path: str, location: str = "query",
                    methods: Optional[List[str]] = None, call: str = "Markup", expression: Optional[str] = None,
                    rel: str = "app.py") -> FindingDescriptor:
    line = line_of(root, rel, snippet)
    text = (root / rel).read_text().splitlines()[line - 1]
    return FindingDescriptor(
        finding_id="pys1-" + "e" * 16, fingerprint="f" * 40, rule_id="PY105", family="xss", sink_family="markup",
        classification="causal", verifier="xss",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line, col=text.index(call)),
                      argument=ArgumentInfo(index=0, expression=expression or source_name)),
        file_path=rel, line_number=line, code=snippet, request_encoding=location,
        source=SourceInfo(expression="request.%s.get('%s')" % ("form" if location == "form" else "args", source_name),
                          kind="http-%s" % location, name=source_name),
        required_inputs=[InputSpec(name=source_name, location=location, role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route_path, methods=methods or ["GET"])))


CASES: Dict[str, Dict[str, Any]] = {
    "xss_markup_text": dict(snippet='return Markup("<h1>Hello', source_name="name", route_path="/greet"),
    "xss_template_attr": dict(snippet="render_template_string(PAGE, q=Markup(q))", source_name="q",
                              route_path="/search"),
    "xss_script_string": dict(snippet="render_template_string(PAGE, user=Markup(user))", source_name="user",
                              route_path="/dash"),
    "xss_post_form": dict(snippet="msg=Markup(msg)", source_name="msg", route_path="/feedback", location="form",
                          methods=["POST"]),
    "xss_template_file": dict(snippet='render_template("note.html"', source_name="body", route_path="/note"),
    "xss_stored": dict(snippet="safe = Markup(body)", source_name="body", route_path="/comments", location="form",
                       methods=["POST"]),
    "xss_dynamic_template": dict(snippet="render_template_string(page, q=Markup(q))", source_name="q",
                                 route_path="/find"),
    "xss_safe_escaped": dict(snippet='return Markup("<h1>Hello', source_name="name", route_path="/greet"),
    "xss_safe_plaintext": dict(snippet='Response(Markup("echo: "', source_name="text", route_path="/echo"),
    "xss_unreached": dict(snippet='    return Markup("<h1>Hello', source_name="name", route_path="/greet"),
}


def descriptor_for(root: Path, name: str) -> FindingDescriptor:
    return make_descriptor(root, **CASES[name])


def plan_ctx(root: Path, descriptor: FindingDescriptor, *, seed: int = 3, recipe: Optional[RequestRecipe] = None,
             limit: int = 12) -> PlanContext:
    app = ADAPTER.discover(root, ADAPTER.detect_all(root)[0])
    route = ADAPTER.resolve_route(app, descriptor)
    assert route is not None
    return PlanContext(descriptor=descriptor, app=app, route=route, adapter=ADAPTER,
                       canary_factory=CanaryFactory(seed=seed), canary_dir="/canary", oracle_url="http://127.0.0.1:9",
                       sink=sink_target_for(descriptor), recipe=recipe or RequestRecipe(), limit=limit,
                       project_root=root)


def plans_for(tmp_path: Path, name: str, **kwargs) -> List[ExploitPlan]:
    root = fixture(tmp_path, name)
    return VERIFIER.build_plans(plan_ctx(root, descriptor_for(root, name), **kwargs))


def slot_value(req: RequestSpec, name: str) -> str:
    if req.json is not None:
        return str(req.json[name])
    if req.form is not None:
        return req.form[name][0]
    return req.query[name][0]


class FakeRun(RunningApp):
    """A scripted app: ``pages`` maps path -> HttpResult (or a callable ``spec -> HttpResult``)."""

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def __init__(self, pages: Optional[Dict[str, Any]] = None) -> None:
        self.pages = pages or {}
        self.requests: List[RequestSpec] = []

    def request(self, spec):
        self.requests.append(spec)
        page = self.pages.get(spec.path)
        if callable(page):
            return page(spec)
        return page if page is not None else HttpResult(status=200, body=b"", headers={"content-type": "text/html"})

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


def html(body: str, status: int = 200, **headers: str) -> HttpResult:
    hdrs = {"content-type": "text/html; charset=utf-8"}
    hdrs.update({k.lower().replace("_", "-"): v for k, v in headers.items()})
    return HttpResult(status=status, body=body.encode(), headers=hdrs)


def bound(plan: ExploitPlan) -> ProbeObservation:
    return ProbeObservation(sink_id=plan.sink.sink_id, file=plan.sink.file, line=plan.sink.line, call=plan.sink.call,
                            matched_planned_sink=True, carries_canary=True)


def eval_ctx(plan: ExploitPlan, response: Optional[HttpResult], *, run: Optional[FakeRun] = None,
             observation: Optional[ProbeObservation] = None, control: Optional[str] = None) -> EvalContext:
    ctl = [c for c in plan.controls if c.name == control][0] if control else None
    return EvalContext(plan=plan, responses=[response] if response is not None else [], run=run or FakeRun(),
                       observation=observation, control=ctl)


def verifier_with(browser: Optional[Any]) -> XssVerifier:
    return XssVerifier(browser)


def token_of(plan: ExploitPlan) -> str:
    return plan.oracle.params["tokens"][0]


# --------------------------------------------------------------------------------------------
# registry
# --------------------------------------------------------------------------------------------

def test_verifier_is_discovered_and_serves_the_xss_family():
    families_base.reset_registry()
    assert families_base.get_verifier("xss") is VERIFIER
    assert families_base.registry_errors().get("xss") is None
    assert VERIFIER.families == ("xss",) and VERIFIER.oracle_kinds == ("browser-xss",)
    assert sink_kind("markupsafe.Markup") == "markup" and sink_kind("django.utils.safestring.mark_safe") == "markup"
    assert sink_kind("make_response") == "response"


# --------------------------------------------------------------------------------------------
# HTML context scanner
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("prefix, category, tag, role", [
    ("", "text", "", ""),
    ("<h1>Hello ", "text", "", ""),
    ("<p>a < b and <b>x</b> ", "text", "", ""),
    ('<input name="q" value="', "attr-dq", "input", "plain"),
    ("<input name='q' value='", "attr-sq", "input", "plain"),
    ("<input name=q value=", "attr-unq", "input", "plain"),
    ("<input value=abc", "attr-unq", "input", "plain"),
    ('<a class="a" href="/u/', "attr-dq", "a", "url"),
    ('<div onclick="go(\'', "attr-dq", "div", "event"),
    ('<div style="color:', "attr-dq", "div", "style"),
    ("<div ", "tag", "div", ""),
    ("<div class=x ", "tag", "div", ""),
    ("<div clas", "tag", "div", ""),
    ("<scr", "tag", "scr", ""),
    ("<!-- note: ", "comment", "", ""),
    ("<!-- done --><p>", "text", "", ""),
    ("<title>", "rcdata", "title", ""),
    ("<textarea name=t>", "rcdata", "textarea", ""),
    ("<textarea>a</textarea><p>", "text", "", ""),
    ("<style>p { color: ", "style", "style", ""),
    ("<style>p{}</style><p>", "text", "", ""),
    ("<script>var a = 1; ", "script-code", "script", ""),
    ('<script>var u = "', "script-dq", "script", ""),
    ("<script>var u = 'x\\'y", "script-sq", "script", ""),
    ("<script>var t = `a ${b} c", "script-tpl", "script", ""),
    ('<script>var u = "a"; // "', "script-code", "script", ""),
    ("<script>/* ' */ var q = ", "script-code", "script", ""),
    ("<script>x</script><p>", "text", "", ""),
    ("<script>var s = '</script><p>", "text", "", ""),
    ('<script type="module">var m = "', "script-dq", "script", ""),
    ('<iframe src="', "attr-dq", "iframe", "url"),
])
def test_scan_context(prefix, category, tag, role):
    ctx = scan_context(prefix)
    assert (ctx.category, ctx.tag, ctx.role) == (category, tag, role), ctx.label


def test_js_state_tracks_strings_comments_and_templates():
    assert js_state("var a = 1;") == "code"
    assert js_state('var a = "x') == "dq" and js_state('var a = "x";') == "code"
    assert js_state("var a = 'it\\'s") == "sq"
    assert js_state('var a = "line\nnext') == "code"          # an unterminated string ends at the newline
    assert js_state("// c") == "lc" and js_state("// c\nvar a = ") == "code"
    assert js_state("/* c") == "bc" and js_state("/* c */ a") == "code"
    assert js_state("`a ${ b + `c ${d}` } e") == "tpl"
    assert js_state("`a ${ b ") == "code"


def test_probe_contexts_finds_every_occurrence_of_a_benign_token():
    body = '<html><title>pysaaa</title><p>pysaaa</p><input value="pysaaa"><script>var u = \'pysaaa\';</script>'
    probe = probe_contexts(body, "pysaaa", "text/html; charset=utf-8")
    assert probe.html and probe.occurrences == 4
    assert [c.category for c in probe.contexts] == ["rcdata", "text", "attr-dq", "script-sq"]
    assert probe_contexts("pysaaa", "pysaaa", "application/json").html is False
    assert probe_contexts("nothing", "pysaaa").contexts == []
    assert is_html_content_type("") and is_html_content_type("text/html;charset=x")
    assert not is_html_content_type("text/plain") and not is_html_content_type("application/json")


def test_template_contexts_follow_loop_variables_and_skip_neutralised_output():
    tpl = ('<ul>{% for c in comments %}<li title="{{ c.title }}">{{ c }}</li>{% endfor %}</ul>'
           "<p>{{ other }}</p><div>{{ comments|forceescape }}</div><script>var q = '{{ q }}';</script>")
    cats = [c.category for c in template_contexts(tpl, {"comments"})]
    assert cats == ["attr-dq", "text"]                         # forceescape output is skipped
    assert [c.category for c in template_contexts(tpl, {"q"})] == ["script-sq"]
    assert template_contexts(tpl, {"missing"}) == []
    assert [c.category for c in template_contexts("<p>{{ v }}</p>", {"v"}, "<b title='")] == ["attr-sq"]


# --------------------------------------------------------------------------------------------
# payload shapes
# --------------------------------------------------------------------------------------------

_FORBIDDEN = re.compile(r"https?:|//[a-z]|fetch|XMLHttpRequest|document\.|window\.|location|cookie|eval|import\(|"
                        r"WebSocket|sendBeacon|localStorage|setTimeout|Function\(|innerHTML|\.src", re.I)


@pytest.mark.parametrize("shape_id", sorted(SHAPES))
def test_every_shape_is_harmless_and_carries_exactly_one_call(shape_id):
    value = SHAPES[shape_id].render("pysabc123", tag="textarea")
    assert not _FORBIDDEN.search(value), value
    assert len(re.findall(r"pyspector_xss\(", value)) == 1
    assert call_regex("pysabc123").search(value)
    assert "pysabc123" in value and "\n" not in value and "\r" not in value
    assert all(ord(c) < 128 for c in value)
    # no tag other than the inert ones the breakout needs; no attribute that loads a resource apart from src=x
    assert set(re.findall(r"<\s*/?\s*([a-z0-9]+)", value)) <= {"img", "svg", "script", "title", "textarea", "style",
                                                              "noscript", "iframe"}


def test_payload_call_validates_tokens():
    assert payload_call("pysabc") == 'pyspector_xss("pysabc")'
    with pytest.raises(ValueError):
        SHAPES["img-onerror"].render('a"b')
    assert "/pysabc/.source" in SHAPES["img-noquote"].render("pysabc") and '"' not in SHAPES["img-noquote"].render("pysabc")


def test_rcdata_shape_closes_the_enclosing_element():
    assert SHAPES["rcdata-close"].render("pysabc", "title").startswith("</title>")
    assert SHAPES["rcdata-close"].render("pysabc", "").startswith("</textarea>")


@pytest.mark.parametrize("ctx, head", [
    (HtmlContext("text"), "img-onerror"),
    (HtmlContext("rcdata", tag="title"), "rcdata-close"),
    (HtmlContext("comment"), "comment-close"),
    (HtmlContext("style", tag="style"), "style-close"),
    (HtmlContext("script-code", tag="script"), "js-code"),
    (HtmlContext("script-dq", tag="script"), "js-dq"),
    (HtmlContext("script-sq", tag="script"), "js-sq"),
    (HtmlContext("script-tpl", tag="script"), "js-tpl"),
    (HtmlContext("attr-dq", tag="input", attr="value", role="plain"), "attr-dq-img"),
    (HtmlContext("attr-sq", tag="input", attr="value", role="plain"), "attr-sq-img"),
    (HtmlContext("attr-unq", tag="input", attr="value", role="plain"), "attr-unq-img"),
    (HtmlContext("attr-dq", tag="div", attr="onclick", role="event"), "attr-dq-img"),
    (HtmlContext("tag", tag="div"), "tag-event"),
])
def test_shape_order_is_specific_then_universal_then_fallbacks(ctx, head):
    order = shape_order(ctx)
    assert order[0] == head and order[1] == "universal"
    assert len(order) == len(set(order)) and set(order) <= set(SHAPES)
    assert "js-dq" in order or head.startswith("js")          # no-bracket fall-backs stay available


def test_shape_order_unknown_context_and_recipe_preference():
    unknown = shape_order(None)
    assert unknown[0] == "universal" and {"js-dq", "js-sq", "attr-dq-event", "attr-sq-event"} <= set(unknown)
    assert SHAPES[shape_order(HtmlContext("text"), "script")[0]].family == "script"
    assert shape_order(HtmlContext("text"), "universal")[0] == "universal"
    assert shape_order(HtmlContext("text"), "nonsense") == shape_order(HtmlContext("text"))
    url = HtmlContext("attr-dq", tag="iframe", attr="src", role="url")
    assert "iframe-js" in shape_order(url) and "iframe-js" not in shape_order(HtmlContext("attr-dq", tag="a", role="url"))


# --------------------------------------------------------------------------------------------
# static slot analysis on the fixture apps
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, flow, category", [
    ("xss_markup_text", "reflected", "text"),
    ("xss_template_attr", "reflected", "attr-dq"),
    ("xss_script_string", "reflected", "script-dq"),
    ("xss_post_form", "reflected", "text"),
    ("xss_template_file", "reflected", "text"),
    ("xss_stored", "stored", "text"),
    ("xss_dynamic_template", "reflected", None),
])
def test_analyze_slot_on_fixtures(tmp_path, name, flow, category):
    root = fixture(tmp_path, name)
    d = descriptor_for(root, name)
    src = (root / "app.py").read_text()

    def read(rel):
        try:
            return (root / rel).read_text()
        except OSError:
            return None
    a = analyze_slot(d, src, read, root)
    if category is None:
        assert a.contexts == []
    else:
        assert a.primary is not None and a.primary.category == category
    assert a.flow == flow or (category is None and a.flow in ("reflected", "unknown"))
    if name == "xss_stored":
        assert a.render_functions == ["list_comments"]
    if name == "xss_template_file":
        assert a.templates == ["templates/note.html"]


def test_analyze_slot_never_raises_and_reports_missing_source():
    d = make_descriptor(Path(FIXTURES / "xss_markup_text"), 'return Markup("<h1>Hello', source_name="name",
                        route_path="/greet")
    assert analyze_slot(d, None).notes == ["source unavailable"]
    assert analyze_slot(d, "def broken(:").contexts == []
    assert analyze_slot(d, "x = 1").notes


def test_analyze_slot_follows_helper_string_building(tmp_path):
    src = ("from flask import Flask, request\nfrom markupsafe import Markup\napp = Flask(__name__)\n"
           "@app.route('/a')\ndef a():\n    n = request.args.get('n')\n"
           "    box = f'<div class=\"c\" title=\"{n}\">x</div>'\n"
           "    return Markup(box)\n")
    (tmp_path / "app.py").write_text(src)
    d = make_descriptor(tmp_path, "return Markup(box)", source_name="n", route_path="/a")
    assert analyze_slot(d, src).primary == HtmlContext("attr-dq", tag="div", attr="title", role="plain")
    src2 = src.replace("f'<div class=\"c\" title=\"{n}\">x</div>'", "'<p>%s</p>' % n")
    assert analyze_slot(d, src2).primary.category == "text"
    src3 = src.replace("f'<div class=\"c\" title=\"{n}\">x</div>'", "'<script>var v = \\'{}\\';</script>'.format(n)")
    assert analyze_slot(d, src3).primary.category == "script-sq"


# --------------------------------------------------------------------------------------------
# prefilter
# --------------------------------------------------------------------------------------------

T = "pysabc123"
CALL = payload_call(T)


@pytest.mark.parametrize("body, landed, reason", [
    ("<h1>Hello <img src=x onerror=%s></h1>" % CALL, True, "executable"),
    ("<svg onload=%s>" % CALL, True, "executable"),
    ('<input value="a" autofocus onfocus=%s x="">' % CALL, True, "executable"),
    ("<iframe src=\"javascript:%s\"></iframe>" % CALL.replace('"', "&quot;"), True, "executable"),
    ("<script>%s</script>" % CALL, True, "executable"),
    ('<script>var u = "";%s;//";</script>' % CALL, True, "executable"),
    ("<p>%s</p>" % CALL, False, "inert"),                                    # a script-looking string in a text node
    ("&lt;img src=x onerror=%s&gt;" % CALL.replace('"', "&quot;"), False, "html-escaped"),
    ("<h1>Hello &lt;img src=x onerror=&quot;%s&quot;&gt;</h1>" % T, False, "html-escaped"),
    ("<h1>Hello imgsrc=x onerror=pyspector_xss(%s)</h1>" % T, False, "inert"),
    ("<h1>Hello</h1>", False, "absent"),
    ('<script>var u = "\\";%s;//";</script>' % CALL.replace('"', '\\"'), False, "inert"),    # still inside the string
    ('<script type="application/json">{"a": "%s"}</script>' % CALL.replace('"', '\\"'), False, "inert"),
    ('<script type="text/template">%s</script>' % CALL, False, "inert"),
    ("<!-- <img src=x onerror=%s> -->" % CALL, False, "inert"),
    ("<textarea><img src=x onerror=%s></textarea>" % CALL, False, "inert"),
    ("<title><img src=x onerror=%s></title>" % CALL, False, "inert"),
    ("<template><img src=x onerror=%s></template>" % CALL, False, "inert"),            # inert template content
    ("<noscript><img src=x onerror=%s></noscript>" % CALL, False, "inert"),
    ("<img src=x onclick=%s>" % CALL, False, "interaction-required"),
    ('<a href="javascript:%s">x</a>' % CALL.replace('"', "&quot;"), False, "interaction-required"),
    ('<input value="x" onfocus=%s>' % CALL, False, "interaction-required"),         # no autofocus
    ("<img src=x onerror=console.log(%s)>" % T, False, "inert"),                    # not the binding call
    ("<img src=x onerror=%s>" % payload_call("pysother"), False, "absent"),          # another plan's token
])
def test_prefilter_cases(body, landed, reason):
    pf = prefilter_html(body, T if "pysother" not in body else T)
    assert (pf.landed, pf.reason) == (landed, reason), pf.to_dict()


def test_prefilter_srcdoc_and_quote_free_call():
    inner = "&lt;img src=x onerror=%s&gt;" % CALL.replace('"', "&quot;")
    pf = prefilter_html('<iframe srcdoc="%s"></iframe>' % inner, T)
    assert pf.landed and pf.executable[0].startswith("srcdoc/")
    assert prefilter_html("<img src=x onerror=pyspector_xss(/%s/.source)>" % T, T).landed


def test_prefilter_ignores_status_but_not_content_type_or_disposition():
    body = "<img src=x onerror=%s>" % CALL
    assert prefilter_html(body, T, "text/html").landed
    assert prefilter_html(body, T, "").landed                                   # missing type: sniffed as HTML
    for ctype in ("text/plain", "application/json", "text/javascript", "image/svg+xml;x"):
        pf = prefilter_html(body, T, ctype)
        assert not pf.landed and pf.reason == "non-html", ctype
    pf = prefilter_html(body, T, "text/html", {"Content-Disposition": "attachment; filename=a.html"})
    assert not pf.landed and pf.reason == "non-html"


def test_prefilter_records_csp_but_does_not_decide_on_it():
    body = "<img src=x onerror=%s>" % CALL
    blocked = prefilter_html(body, T, "text/html", {"content-security-policy": "default-src 'none'; script-src 'self'"})
    assert blocked.landed and blocked.csp == "blocks-inline"
    assert "forbids inline script" in blocked.summary()
    assert prefilter_html(body, T, "text/html", {"content-security-policy": "script-src 'unsafe-inline'"}).csp == "allows-inline"
    meta = prefilter_html('<meta http-equiv="Content-Security-Policy" content="script-src \'self\'">' + body, T)
    assert meta.csp == "blocks-inline"
    assert csp_effect([]) == ""
    assert csp_effect(["script-src 'unsafe-inline' 'nonce-abc'"]) == "blocks-inline"
    assert csp_effect(["img-src *"]) == "allows-inline"
    assert csp_effect(["default-src 'self' 'unsafe-inline'"]) == "allows-inline"


# --------------------------------------------------------------------------------------------
# plan generation
# --------------------------------------------------------------------------------------------

def test_plans_are_fresh_context_specific_and_complete(tmp_path):
    plans = plans_for(tmp_path, "xss_template_attr")
    assert plans[0].shape["context"] == "attr-dq" and plans[0].shape["payload"] == "attr-dq-img"
    assert plans[1].shape["payload"] == "universal"
    tokens = [p.oracle.params["tokens"] for p in plans]
    flat = [t for pair in tokens for t in pair]
    assert len(flat) == len(set(flat)) and all(re.fullmatch(r"pys[0-9a-f]{16}", t) for t in flat)
    for p in plans:
        token, control = p.oracle.params["tokens"]
        assert p.verifier == "xss" and p.oracle.kind == "browser-xss" and p.family == "xss"
        value = slot_value(p.request, "q")
        assert value == p.oracle.params["payload"] and token in value and control not in value
        assert call_regex(token).search(value)
        names = {c.name: c for c in p.controls}
        assert slot_value(names["negative"].request, "q") == control          # benign token, same slot
        assert names["negative"].kind == "negative" and names["legitimate"].kind == "legitimate"
        assert slot_value(names["legitimate"].request, "q") == "hello"
        assert p.oracle.params["controls"]["negative"]["tokens"] == [control]
        assert p.request.path == names["negative"].request.path == "/search"


def test_first_plan_only_is_adaptive_and_stored_flows_never_are(tmp_path):
    plans = plans_for(tmp_path, "xss_markup_text")
    assert [p.oracle.params["adaptive"] for p in plans][:3] == [True, False, False]
    stored = plans_for(tmp_path, "xss_stored")
    assert not any(p.oracle.params["adaptive"] for p in stored)


@pytest.mark.parametrize("name, first", [
    ("xss_markup_text", "img-onerror"), ("xss_script_string", "js-dq"), ("xss_template_file", "img-onerror"),
    ("xss_dynamic_template", "universal"),
])
def test_first_shape_by_context(tmp_path, name, first):
    plans = plans_for(tmp_path, name)
    assert plans[0].shape["payload"] == first
    assert len({p.shape["payload"] for p in plans}) == len(plans)


def test_limit_and_recipe_payload_family(tmp_path):
    assert len(plans_for(tmp_path, "xss_markup_text", limit=3)) == 3
    recipe = RequestRecipe(payload_family="script", operators=["select-payload-family"], recipe_ids=["r1"])
    plans = plans_for(tmp_path, "xss_markup_text", recipe=recipe)
    assert plans[0].shape["family"] == "script" and plans[0].operators == ["select-payload-family"]
    assert plans[0].recipes == ["r1"]
    recipe = RequestRecipe(payload_family="attribute")
    assert plans_for(tmp_path, "xss_markup_text", recipe=recipe)[0].shape["family"] == "attribute"


def test_recipe_value_encoding_disables_the_context_probe(tmp_path):
    plans = plans_for(tmp_path, "xss_markup_text", recipe=RequestRecipe(value_encoding="base64"))
    assert plans and not any(p.oracle.params["adaptive"] for p in plans)


def test_post_form_plans_use_the_body(tmp_path):
    p = plans_for(tmp_path, "xss_post_form")[0]
    assert p.request.method == "POST" and p.request.encoding == "form" and p.request.form["msg"][0].startswith("<img")


def test_stored_plans_send_the_payload_with_the_store_request_and_list_render_pages(tmp_path):
    plans = plans_for(tmp_path, "xss_stored")
    p = plans[0]
    assert p.shape["flow"] == "stored" and p.request.method == "POST" and p.request.path == "/comments"
    visit = p.oracle.params["visit"]
    assert [v["path"] for v in visit] == ["/comments"] and visit[0]["method"] == "GET"
    assert p.oracle.params["controls"]["negative"]["visit"] == visit
    assert slot_value(p.controls[0].request, "body") == p.oracle.params["tokens"][1]


def test_stored_flow_without_a_render_route_records_a_note(tmp_path):
    root = fixture(tmp_path, "xss_stored")
    src = (root / "app.py").read_text().replace('methods=["GET"]', 'methods=["PUT"]')
    (root / "app.py").write_text(src)
    ctx = plan_ctx(root, descriptor_for(root, "xss_stored"))
    assert VERIFIER.build_plans(ctx) == []
    assert any("no GET route renders the stored value" in n for n in ctx.notes)


def test_plans_survive_rebinding_for_replay(tmp_path):
    p = plans_for(tmp_path, "xss_markup_text")[0]
    old_token, old_control = p.oracle.params["tokens"]
    fresh = rebind_plan(p, [(old_token, "pysnew00000000aa"), (old_control, "pysnew00000000bb")])
    assert "pysnew00000000aa" in slot_value(fresh.request, "name") and old_token not in slot_value(fresh.request, "name")
    assert fresh.oracle.params["payload"] == slot_value(fresh.request, "name")
    assert call_regex("pysnew00000000aa").search(fresh.oracle.params["payload"])


# --------------------------------------------------------------------------------------------
# evaluate: exploit
# --------------------------------------------------------------------------------------------

PAGE_OK = "<html><body><h1>Hello %s</h1></body></html>"


def page_for(plan: ExploitPlan, template: str = PAGE_OK, **headers: str) -> HttpResult:
    return html(template % plan.oracle.params["payload"], **headers)


def test_executed_token_with_landed_payload_and_bound_sink_is_the_effect(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    browser = FakeBrowser(executes=lambda url, spec: [token_of(plan)])
    out = verifier_with(browser).evaluate(eval_ctx(plan, page_for(plan), observation=bound(plan)))
    assert out.effect_observed and out.evidence.observed and out.evidence.kind == "browser-xss"
    assert out.evidence.data["token"] == token_of(plan) and out.evidence.data["sink"]["matched_planned_sink"]
    assert "executable" in out.evidence.data["prefilter"][0]["reason"]
    assert len(browser.visits) == 1 and browser.visits[0][1].path == "/greet"
    assert not isinstance(out, XssEvalOutcome) or out.inconclusive_reason is None


def test_oracle_reports_the_raw_effect_even_when_the_sink_is_not_bound(tmp_path):
    """The engine owns the sink gate; evaluate keeps the raw verdict (fix proof needs it) and notes the gap."""
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    browser = FakeBrowser(executes=[token_of(plan)])
    out = verifier_with(browser).evaluate(eval_ctx(plan, page_for(plan), observation=None))
    assert out.effect_observed and out.evidence.observed
    assert any("planned sink was not observed" in n for n in out.notes)


def test_landed_but_not_executed_is_not_the_effect(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    browser = FakeBrowser(executes=[])
    out = verifier_with(browser).evaluate(eval_ctx(plan, page_for(plan), observation=bound(plan)))
    assert not out.effect_observed and not out.evidence.observed and browser.visits
    assert "no script carrying token" in out.evidence.detail


def test_csp_blocked_script_is_reported_as_such(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    response = page_for(plan, **{"Content-Security-Policy": "default-src 'none'; script-src 'self'"})
    out = verifier_with(FakeBrowser(executes=[])).evaluate(eval_ctx(plan, response, observation=bound(plan)))
    assert not out.effect_observed and "Content-Security-Policy forbids inline script" in out.evidence.detail
    assert out.evidence.data["prefilter"][0]["csp"] == "blocks-inline"


def test_a_foreign_token_never_counts(tmp_path):
    p1, p2 = plans_for(tmp_path, "xss_markup_text")[:2]
    browser = FakeBrowser(executes=[token_of(p2)])               # the OTHER plan's token (stale / forged / replayed)
    out = verifier_with(browser).evaluate(eval_ctx(p1, page_for(p1), observation=bound(p1)))
    assert not out.effect_observed and not out.evidence.observed
    assert any("another token executed" in n for n in out.notes)
    stale = verifier_with(FakeBrowser(executes=["pys0000000000000000"]))
    assert not stale.evaluate(eval_ctx(p1, page_for(p1), observation=bound(p1))).effect_observed


@pytest.mark.parametrize("template, reason", [
    ("<h1>Hello &lt;img src=x onerror=&quot;%s&quot;&gt;</h1>", "html-escaped"),
    ("<h1>Hello</h1>", "absent"),
    ("<!-- %s -->", "inert"),
])
def test_unlanded_payload_never_reaches_the_browser(tmp_path, template, reason):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    token = token_of(plan)
    body = template % token if "%s" in template else template
    browser = FakeBrowser(executes=[token])                       # would "confirm" anything it were asked
    out = verifier_with(browser).evaluate(eval_ctx(plan, html(body), observation=bound(plan)))
    assert not out.effect_observed and not out.evidence.observed and browser.visits == []
    assert reason in out.evidence.detail


def test_escaped_output_of_a_real_escaper_is_not_the_effect(tmp_path):
    import html as html_lib
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    page = "<h1>Hello %s</h1>" % html_lib.escape(plan.oracle.params["payload"], quote=True)
    browser = FakeBrowser(executes=[token_of(plan)])
    out = verifier_with(browser).evaluate(eval_ctx(plan, html(page), observation=bound(plan)))
    assert not out.effect_observed and browser.visits == [] and "html-escaped" in out.evidence.detail


def test_non_html_and_error_responses(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    v = verifier_with(FakeBrowser(executes=[token_of(plan)]))
    plain = HttpResult(status=200, body=plan.oracle.params["payload"].encode(), headers={"content-type": "text/plain"})
    assert not v.evaluate(eval_ctx(plan, plain, observation=bound(plan))).effect_observed
    assert not v.evaluate(eval_ctx(plan, None)).effect_observed
    assert not v.evaluate(eval_ctx(plan, HttpResult(status=0, error="refused"))).effect_observed
    # an error status does NOT matter: browsers render a 4xx/5xx body (the engine's sink binding decides)
    err = html(PAGE_OK % plan.oracle.params["payload"], status=500)
    assert v.evaluate(eval_ctx(plan, err, observation=bound(plan))).effect_observed


def test_browser_unavailable_is_inconclusive_never_verified(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    v = verifier_with(FakeBrowser(is_available=False, reason="playwright is not installed"))
    out = v.evaluate(eval_ctx(plan, page_for(plan), observation=bound(plan)))
    assert isinstance(out, XssEvalOutcome) and out.inconclusive_reason == "browser-unavailable"
    assert out.evidence.observed is False                        # proof_errors can never accept this
    assert out.effect_observed is True                           # lets the engine's partial-proof path say "inconclusive"
    assert out.evidence.data["reason"] == "browser-unavailable"
    assert "playwright is not installed" in out.evidence.detail and "executable position" in out.evidence.detail
    # prefilter evidence only: without a bound sink there is not even a partial result
    unbound = v.evaluate(eval_ctx(plan, page_for(plan), observation=None))
    assert unbound.effect_observed is False and unbound.inconclusive_reason == "browser-unavailable"
    # and a neutralised page is still a plain negative, browser or not
    escaped = v.evaluate(eval_ctx(plan, html("<h1>Hello</h1>"), observation=bound(plan)))
    assert not escaped.effect_observed and getattr(escaped, "inconclusive_reason", None) is None


def test_browser_error_without_any_execution_is_inconclusive(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    v = verifier_with(FakeBrowser(executes=[], error="TimeoutError: navigation timed out"))
    out = v.evaluate(eval_ctx(plan, page_for(plan), observation=bound(plan)))
    assert isinstance(out, XssEvalOutcome) and out.inconclusive_reason == "browser-error"
    assert not out.evidence.observed


def test_browser_error_after_execution_still_counts_the_execution(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    v = verifier_with(FakeBrowser(executes=[token_of(plan)], error="late console error"))
    assert v.evaluate(eval_ctx(plan, page_for(plan), observation=bound(plan))).effect_observed


def test_unreachable_app_url_is_inconclusive(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]

    class DockerRun(FakeRun):
        base_url = "http://app:8000"
    v = verifier_with(FakeBrowser(executes=[token_of(plan)]))
    out = v.evaluate(eval_ctx(plan, page_for(plan), run=DockerRun(), observation=bound(plan)))
    assert out.inconclusive_reason == "browser-unreachable" and not out.evidence.observed

    class Inside(FakeBrowser):
        reaches_sandbox_network = True
    ok = XssVerifier(Inside(executes=[token_of(plan)])).evaluate(
        eval_ctx(plan, page_for(plan), run=DockerRun(), observation=bound(plan)))
    assert ok.effect_observed and ok.evidence.observed


def test_browser_visits_are_cached_per_request_and_token(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    browser = FakeBrowser(executes=[token_of(plan)])
    v = verifier_with(browser)
    for _ in range(4):
        assert v.evaluate(eval_ctx(plan, page_for(plan), observation=bound(plan))).effect_observed
    assert len(browser.visits) == 1
    other = plans_for(tmp_path, "xss_markup_text", seed=9)[0]
    v.evaluate(eval_ctx(other, page_for(other), observation=bound(other)))
    assert len(browser.visits) == 2


def test_default_browser_can_be_disabled_by_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("PYSPECTOR_XSS_BROWSER", "off")
    v = XssVerifier()
    assert not v.browser.available() and "PYSPECTOR_XSS_BROWSER" in v.browser.unavailable_reason()


def test_use_browser_restores_the_previous_oracle():
    before = VERIFIER._browser
    fake = FakeBrowser()
    with use_browser(fake) as v:
        assert v is VERIFIER and VERIFIER.browser is fake
    assert VERIFIER._browser is before


# --------------------------------------------------------------------------------------------
# evaluate: stored flow
# --------------------------------------------------------------------------------------------

def test_stored_flow_visits_the_render_page_not_the_store_response(tmp_path):
    plan = plans_for(tmp_path, "xss_stored")[0]
    token = token_of(plan)
    listing = html("<ul><li>%s</li></ul>" % plan.oracle.params["payload"])
    run = FakeRun({"/comments": listing})
    browser = FakeBrowser(executes=[token])
    stored_response = HttpResult(status=201, body=b"stored", headers={"content-type": "text/html"})
    out = verifier_with(browser).evaluate(eval_ctx(plan, stored_response, run=run, observation=bound(plan)))
    assert out.effect_observed and out.evidence.data["page"] == "/comments"
    assert [v[1].path for v in browser.visits] == ["/comments"] and browser.visits[0][1].method == "GET"


def test_stored_flow_with_an_escaping_render_page_is_not_the_effect(tmp_path):
    import html as html_lib
    plan = plans_for(tmp_path, "xss_stored")[0]
    run = FakeRun({"/comments": html("<li>%s</li>" % html_lib.escape(plan.oracle.params["payload"]))})
    browser = FakeBrowser(executes=[token_of(plan)])
    out = verifier_with(browser).evaluate(eval_ctx(plan, HttpResult(status=201, body=b"stored"), run=run,
                                                   observation=bound(plan)))
    assert not out.effect_observed and browser.visits == []


def test_stored_precheck_refuses_a_page_that_already_contains_the_token(tmp_path):
    plan = plans_for(tmp_path, "xss_stored")[0]
    stale = FakeRun({"/comments": html("<li>%s</li>" % token_of(plan))})
    reason = verifier_with(FakeBrowser()).precheck(eval_ctx(plan, None, run=stale))
    assert reason and "already present" in reason
    assert verifier_with(FakeBrowser()).precheck(eval_ctx(plan, None, run=FakeRun({"/comments": html("<ul></ul>")}))) is None


# --------------------------------------------------------------------------------------------
# evaluate: controls
# --------------------------------------------------------------------------------------------

def test_negative_control_passes_when_nothing_executes(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    control_token = plan.oracle.params["tokens"][1]
    browser = FakeBrowser(executes=[])
    benign = html("<h1>Hello %s</h1>" % control_token)
    out = verifier_with(browser).evaluate(eval_ctx(plan, benign, control="negative"))
    assert not out.effect_observed and "benign value did not execute" in out.evidence.detail
    assert [v[1].query["name"][0] for v in browser.visits] == [control_token]


def test_negative_control_fails_when_something_executes_in_the_slot(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    control_token = plan.oracle.params["tokens"][1]
    benign = html("<h1>Hello %s</h1>" % control_token)
    for executed in ([control_token], [token_of(plan)]):         # the benign token, or a persisted exploit token
        out = verifier_with(FakeBrowser(executes=executed)).evaluate(eval_ctx(plan, benign, control="negative"))
        assert out.effect_observed and out.evidence.observed


def test_stored_negative_control_ignores_the_exploit_token_that_is_legitimately_stored(tmp_path):
    plan = plans_for(tmp_path, "xss_stored")[0]
    control_token = plan.oracle.params["tokens"][1]
    run = FakeRun({"/comments": html("<li>%s</li><li>%s</li>" % (plan.oracle.params["payload"], control_token))})
    v = verifier_with(FakeBrowser(executes=[token_of(plan)]))                # the earlier payload still runs
    out = v.evaluate(eval_ctx(plan, HttpResult(status=201, body=b"stored"), run=run, control="negative"))
    assert not out.effect_observed


def test_control_without_a_browser_never_claims_an_effect(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    out = verifier_with(FakeBrowser(is_available=False)).evaluate(
        eval_ctx(plan, html("<h1>x</h1>"), control="negative"))
    assert not out.effect_observed and "browser-unavailable" in out.evidence.detail


def test_legitimate_controls_are_not_oracle_evaluated(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    out = verifier_with(FakeBrowser(executes=[token_of(plan)])).evaluate(
        eval_ctx(plan, html("<h1>hello</h1>"), control="legitimate"))
    assert not out.effect_observed


# --------------------------------------------------------------------------------------------
# precheck: context probe of the benign response
# --------------------------------------------------------------------------------------------

def test_context_probe_retargets_the_first_plan_to_the_observed_context(tmp_path):
    plan = plans_for(tmp_path, "xss_dynamic_template")[0]
    assert plan.shape["payload"] == "universal" and plan.oracle.params["adaptive"]
    control_token = plan.oracle.params["tokens"][1]
    token = token_of(plan)

    def page(spec: RequestSpec) -> HttpResult:
        return html("<html><body><input name='q' value='%s'></body></html>" % spec.query["q"][0])
    run = FakeRun({"/find": page})
    assert verifier_with(FakeBrowser()).precheck(eval_ctx(plan, None, run=run)) is None
    assert plan.shape["payload"] == "attr-sq-img" and plan.shape["context"] == "attr-sq"
    value = slot_value(plan.request, "q")
    assert value.startswith("'>") and token in value and value == plan.oracle.params["payload"]
    assert plan.oracle.params["probe"]["retargeted"] and plan.oracle.params["adaptive"] is False
    assert [r.query["q"][0] for r in run.requests] == [control_token]       # exactly one benign probe request
    # frozen: a second precheck (replay of the stored plan) does not probe again
    verifier_with(FakeBrowser()).precheck(eval_ctx(plan, None, run=run))
    assert len(run.requests) == 1


def test_context_probe_keeps_the_plan_when_the_page_matches_or_is_unusable(tmp_path):
    plan = plans_for(tmp_path, "xss_markup_text")[0]
    before = slot_value(plan.request, "name")
    run = FakeRun({"/greet": lambda spec: html("<h1>Hello %s</h1>" % spec.query["name"][0])})
    verifier_with(FakeBrowser()).precheck(eval_ctx(plan, None, run=run))
    assert slot_value(plan.request, "name") == before and plan.oracle.params["probe"]["retargeted"] is False

    for n, bad in enumerate((HttpResult(status=0, error="refused"),
                             HttpResult(status=200, body=b'{"q": "x"}', headers={"content-type": "application/json"}),
                             html("<p>no reflection at all</p>"))):
        p = plans_for(tmp_path, "xss_dynamic_template", seed=20 + n)[0]
        before = slot_value(p.request, "q")
        verifier_with(FakeBrowser()).precheck(eval_ctx(p, None, run=FakeRun({"/find": bad})))
        assert slot_value(p.request, "q") == before and p.shape["payload"] == "universal"
        assert not p.oracle.params["adaptive"]               # one probe per plan, successful or not


def test_context_probe_survives_percent_encoded_path_variants(tmp_path):
    """The replacement also finds a percent-encoded payload (path-carried values)."""
    from pyspector.verify.families.xss import _replace_value
    spec = RequestSpec(path="/u/%3Cb%3E", query={"q": ["<b>"]})
    new, count = _replace_value(spec, "<b>", "<i>")
    assert count == 2 and new.path == "/u/%3Ci%3E" and new.query["q"] == ["<i>"]
    assert _replace_value(spec, "absent", "x")[1] == 0
