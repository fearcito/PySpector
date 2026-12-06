"""Tests for the ``context-aware-escaping`` operator: exact output, formatting preservation, parse validity, REAL
behaviour (original vs fixed code executed on benign and malicious input, no double escaping), contract
refusals, parameters and engine integration."""
from __future__ import annotations

import ast
import json
import shutil
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

import pytest

from pyspector.findings.model import InputSpec
from pyspector.fix import registry
from pyspector.fix.engine import FixEngine
from pyspector.fix.operators.base import Edit, NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import call_span, dedent, line_of, make_descriptor, run_python, scratch_dir

OP = "context-aware-escaping"
FAMILY = "xss"

DJ = "from django.utils.safestring import mark_safe\n"
MK = "from markupsafe import Markup\n"


def run_op(source: str, call: str, *, needle: Optional[str] = None, params: Optional[Dict[str, Any]] = None,
           raw: Optional[bytes] = None, tainted: Sequence[str] = (), **desc_kw: Any) -> Edit:
    src = dedent(source) if raw is None else raw.decode("utf-8")
    line = line_of(src, needle or (call.split(".")[-1] + "("))
    holder = scratch_dir()
    (holder / "app.py").write_bytes(raw if raw is not None else src.encode("utf-8"))
    descriptor = make_descriptor("app.py", line, call, family=FAMILY, **desc_kw)
    descriptor.required_inputs = [InputSpec(name=n, role="tainted") for n in tainted]
    ctx = build_context(holder, descriptor)
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    assert not op.postconditions(ctx, edit, validated)
    ast.parse(edit.new_source)
    return edit


def refusal(source: str, call: str, **kw: Any) -> str:
    with pytest.raises(NoSafeFix) as info:
        run_op(source, call, **kw)
    return info.value.reason


# --------------------------------------------------------------------------------------------
# registration / schema
# --------------------------------------------------------------------------------------------

def test_registered_with_id_family_and_typed_schema():
    op = registry.get(OP)
    assert op.families == (FAMILY,)
    assert OP in [o.id for o in registry.for_family(FAMILY)]
    assert registry.validate_params(OP, {}) == {"mode": "auto"}
    for mode in ("format", "escape"):
        assert registry.validate_params(OP, {"mode": mode}) == {"mode": mode}
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"mode": "sanitize"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"x": 1})


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

FH = "from django.utils.html import format_html\n"
CE = "from django.utils.html import conditional_escape\n"

EXACT = [
    # -- Django mark_safe -> format_html -------------------------------------------------------
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe("<b>" + request.GET["n"] + "</b>")\n', "mark_safe", {},
        DJ + FH + 'def v(request):\n    return format_html("<b>{}</b>", request.GET["n"])\n', id="concat-request-accessor"),
    pytest.param(
        DJ + 'def v(request):\n    name = request.GET.get("name", "x")\n    return mark_safe(f"<i>{name}</i>")\n', "mark_safe", {},
        DJ + FH + 'def v(request):\n    name = request.GET.get("name", "x")\n    return format_html("<i>{}</i>", name)\n',
        id="fstring-local-derived-from-request"),
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe("<b>%s</b>" % request.GET["n"])\n', "mark_safe", {},
        DJ + FH + 'def v(request):\n    return format_html("<b>{}</b>", request.GET["n"])\n', id="percent"),
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe("<b>{}</b>".format(request.GET["n"]))\n', "mark_safe", {},
        DJ + FH + 'def v(request):\n    return format_html("<b>{}</b>", request.GET["n"])\n', id="str-format"),
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe("<a>" + request.GET["a"] + "</a><b>" + request.GET["b"] + "</b>")\n', "mark_safe", {},
        DJ + FH + 'def v(request):\n    return format_html("<a>{}</a><b>{}</b>", request.GET["a"], request.GET["b"])\n', id="two-values"),
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe("<p style=\'a{b}\'>" + request.GET["n"] + "</p>")\n', "mark_safe", {},
        DJ + FH + 'def v(request):\n    return format_html("<p style=\'a{{b}}\'>{}</p>", request.GET["n"])\n', id="constant-braces-doubled"),
    pytest.param(
        DJ + 'HEAD = "<h1>x {y}</h1>"\n\ndef v(request):\n    return mark_safe(HEAD + "<b>" + request.GET["n"] + "</b>")\n', "mark_safe", {},
        DJ + FH + 'HEAD = "<h1>x {y}</h1>"\n\ndef v(request):\n    return format_html("<h1>x {{y}}</h1><b>{}</b>", request.GET["n"])\n',
        id="module-constant-inlined-as-text"),
    pytest.param(
        DJ + 'import html\n\ndef v(request):\n    return mark_safe("<b>" + html.escape(request.GET["n"]) + "</b>")\n', "mark_safe", {},
        DJ + 'import html\n' + FH + '\ndef v(request):\n    return format_html("<b>{}</b>", request.GET["n"])\n', id="html-escape-unwrapped"),
    pytest.param(
        DJ + "from django.utils.html import escape\n\ndef v(request):\n    return mark_safe(\"<b>\" + escape(request.GET[\"a\"]) + request.GET[\"b\"] + \"</b>\")\n",
        "mark_safe", {},
        DJ + "from django.utils.html import escape\n" + FH + '\ndef v(request):\n    return format_html("<b>{}{}</b>", escape(request.GET["a"]), request.GET["b"])\n',
        id="django-escape-kept-no-double-escaping"),
    pytest.param(
        DJ + "from django.utils.html import format_html\n\ndef v(request):\n    return mark_safe(\"<b>\" + request.GET[\"n\"] + \"</b>\")\n",
        "mark_safe", {},
        DJ + "from django.utils.html import format_html\n\ndef v(request):\n    return format_html(\"<b>{}</b>\", request.GET[\"n\"])\n",
        id="existing-import-reused"),
    pytest.param(
        DJ + "from django.utils.html import format_html as fh\n\ndef v(request):\n    return mark_safe(\"<b>\" + request.GET[\"n\"] + \"</b>\")\n",
        "mark_safe", {},
        DJ + "from django.utils.html import format_html as fh\n\ndef v(request):\n    return fh(\"<b>{}</b>\", request.GET[\"n\"])\n",
        id="existing-aliased-import-reused"),
    pytest.param(
        DJ + 'def v(request):\n    page = "<b>" + request.GET["n"] + "</b>"\n    return mark_safe(page)\n', "mark_safe", {},
        DJ + FH + 'def v(request):\n    page = format_html("<b>{}</b>", request.GET["n"])\n    return page\n',
        id="single-use-local-rewritten-and-sink-becomes-the-name"),
    pytest.param(
        '"""Doc."""\nfrom __future__ import annotations\n\n' + DJ + '\ndef v(request):\n    return mark_safe("<b>" + request.GET["n"] + "</b>")  # keep\n',
        "mark_safe", {},
        '"""Doc."""\nfrom __future__ import annotations\n\n' + DJ + FH + '\ndef v(request):\n    return format_html("<b>{}</b>", request.GET["n"])  # keep\n',
        id="import-after-leading-block-trailing-comment-kept"),
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe(\n        "<b>" + request.GET["n"] + "</b>"\n    )\n', "mark_safe", {},
        DJ + FH + 'def v(request):\n    return format_html("<b>{}</b>", request.GET["n"])\n', id="multi-line-argument-collapses-into-the-call"),
    # -- Django mark_safe -> conditional_escape ------------------------------------------------
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe(request.GET["q"])\n', "mark_safe", {},
        DJ + CE + 'def v(request):\n    return conditional_escape(request.GET["q"])\n', id="wholly-request-value"),
    pytest.param(
        DJ + 'def v(request):\n    q = request.GET.get("q", "")\n    return mark_safe(q)\n', "mark_safe", {},
        DJ + CE + 'def v(request):\n    q = request.GET.get("q", "")\n    return conditional_escape(q)\n', id="wholly-local-from-request"),
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe(str(request.GET["q"]).strip())\n', "mark_safe", {},
        DJ + CE + 'def v(request):\n    return conditional_escape(str(request.GET["q"]).strip())\n', id="wholly-wrapped-accessor"),
    pytest.param(
        DJ + 'def v(request, name):\n    return mark_safe(name)\n', "mark_safe", {"tainted": ("name",)},
        DJ + CE + 'def v(request, name):\n    return conditional_escape(name)\n', id="wholly-parameter-the-finding-traces-as-tainted"),
    pytest.param(
        DJ + 'def v(request):\n    return mark_safe("<b>" + request.GET["q"] + "</b>")\n', "mark_safe", {"mode": "escape"},
        DJ + CE + 'def v(request):\n    return conditional_escape("<b>" + request.GET["q"] + "</b>")\n', id="explicit-escape-mode"),
    pytest.param(
        DJ + "from django.utils.html import conditional_escape as ce\n\ndef v(request):\n    return mark_safe(request.GET['q'])\n", "mark_safe", {},
        DJ + "from django.utils.html import conditional_escape as ce\n\ndef v(request):\n    return ce(request.GET['q'])\n", id="alias-reused"),
    pytest.param(
        "from django.utils.safestring import SafeString\n\ndef v(request):\n    return SafeString(\"<b>\" + request.GET[\"q\"] + \"</b>\")\n", "SafeString", {},
        "from django.utils.safestring import SafeString\n" + FH + "\ndef v(request):\n    return format_html(\"<b>{}</b>\", request.GET[\"q\"])\n", id="safestring"),
    # -- markupsafe.Markup ---------------------------------------------------------------------------
    pytest.param(
        MK + 'def v(request):\n    return Markup("<b>" + request.args["n"] + "</b>")\n', "Markup", {},
        MK + 'def v(request):\n    return Markup("<b>{}</b>").format(request.args["n"])\n', id="markup-concat"),
    pytest.param(
        MK + 'def v(request):\n    n = request.args.get("n")\n    return Markup(f"<p>{n} {{ok}}</p>")\n', "Markup", {},
        MK + 'def v(request):\n    n = request.args.get("n")\n    return Markup("<p>{} {{ok}}</p>").format(n)\n', id="markup-fstring-braces-kept"),
    pytest.param(
        MK + 'def v(request):\n    page = "<b>" + request.args["n"] + "</b>"\n    return Markup(page)\n', "Markup", {},
        MK + 'def v(request):\n    page = Markup("<b>{}</b>").format(request.args["n"])\n    return page\n', id="markup-local"),
    pytest.param(
        MK + 'def v(request):\n    return Markup(request.args["q"])\n', "Markup", {},
        MK + "from markupsafe import escape\n" + 'def v(request):\n    return escape(request.args["q"])\n', id="markup-wholly"),
    pytest.param(
        "from markupsafe import Markup, escape\n\ndef v(request):\n    return Markup(request.args['q'])\n", "Markup", {},
        "from markupsafe import Markup, escape\n\ndef v(request):\n    return escape(request.args['q'])\n", id="markup-escape-already-imported"),
    pytest.param(
        "import markupsafe\nfrom markupsafe import Markup\n\ndef v(request):\n    return Markup(request.args['q'])\n", "Markup", {},
        "import markupsafe\nfrom markupsafe import Markup\nfrom markupsafe import escape\n\ndef v(request):\n    return escape(request.args['q'])\n",
        id="markup-escape-import-added"),
    pytest.param(
        "from flask import Markup, request\n\ndef v():\n    return Markup('<i>' + request.args['q'] + '</i>')\n", "Markup", {},
        "from flask import Markup, request\n\ndef v():\n    return Markup('<i>{}</i>').format(request.args['q'])\n", id="flask-markup-single-quotes"),
    pytest.param(
        "import markupsafe\n\ndef v(request):\n    return markupsafe.Markup('<i>' + request.args['q'] + '</i>')\n", "markupsafe.Markup", {},
        "import markupsafe\n\ndef v(request):\n    return markupsafe.Markup('<i>{}</i>').format(request.args['q'])\n", id="qualified-markup"),
    # -- autoescape enforcement ------------------------------------------------------------------------
    pytest.param(
        "from jinja2 import Environment, FileSystemLoader\nenv = Environment(loader=FileSystemLoader('t'))\n", "Environment", {},
        "from jinja2 import Environment, FileSystemLoader\nenv = Environment(loader=FileSystemLoader('t'), autoescape=True)\n",
        id="environment-adds-autoescape"),
    pytest.param(
        "from jinja2 import Environment\nenv = Environment()\n", "Environment", {},
        "from jinja2 import Environment\nenv = Environment(autoescape=True)\n", id="environment-without-arguments"),
    pytest.param(
        "from jinja2 import Environment\nenv = Environment(autoescape=False, trim_blocks=True)\n", "Environment", {},
        "from jinja2 import Environment\nenv = Environment(autoescape=True, trim_blocks=True)\n", id="environment-false-replaced"),
    pytest.param(
        "import jinja2\nenv = jinja2.Environment(loader=None, autoescape=None)\n", "jinja2.Environment", {},
        "import jinja2\nenv = jinja2.Environment(loader=None, autoescape=True)\n", id="environment-none-replaced"),
    pytest.param(
        "from jinja2 import Template\n\ndef f(s):\n    return Template(s, autoescape=False)\n", "Template", {},
        "from jinja2 import Template\n\ndef f(s):\n    return Template(s, autoescape=True)\n", id="template-constructor"),
    pytest.param(
        "from jinja2 import Environment\nenv = Environment(\n    loader=None,\n    trim_blocks=True,\n)\n", "Environment", {},
        "from jinja2 import Environment\nenv = Environment(\n    loader=None,\n    trim_blocks=True,\n    autoescape=True,\n)\n",
        id="environment-multiline-layout"),
    pytest.param(
        "from flask import render_template_string, request\n\ndef f():\n    return render_template_string(\"<p>{{ x|safe }}</p>\", x=request.args['x'])\n",
        "render_template_string", {},
        "from flask import render_template_string, request\n\ndef f():\n    return render_template_string(\"<p>{{ x }}</p>\", x=request.args['x'])\n",
        id="render-template-string-drops-safe"),
    pytest.param(
        "from flask import render_template_string, request\n\ndef f():\n    return render_template_string('<i>{{y | safe}}</i>{{ z|safe }}', y=request.args['y'], z='lit')\n",
        "render_template_string", {},
        "from flask import render_template_string, request\n\ndef f():\n    return render_template_string('<i>{{y}}</i>{{ z|safe }}', y=request.args['y'], z='lit')\n",
        id="render-template-string-only-request-variables"),
]


@pytest.mark.parametrize("source,call,params,expected", EXACT)
def test_exact_output(source, call, params, expected):
    params = dict(params)
    tainted = tuple(params.pop("tainted", ()))
    edit = run_op(source, call, params=params, tainted=tainted)
    assert edit.new_source == expected


def test_non_ascii_text_and_spans():
    src = DJ + '# café\ndef v(request):\n    café = 1; return mark_safe("<b>☕ " + request.GET["n"] + "</b>")  # é\n'
    line = line_of(src, "mark_safe(\"")
    edit = run_op(src, "mark_safe", **call_span(src, line))
    assert 'café = 1; return format_html("<b>☕ {}</b>", request.GET["n"])  # é' in edit.new_source


def test_crlf_is_preserved():
    raw = (DJ.replace("\n", "\r\n") + 'def v(request):\r\n    return mark_safe("<b>" + request.GET["n"])\r\n').encode()
    out = run_op("", "mark_safe", raw=raw).new_source
    assert out == ("from django.utils.safestring import mark_safe\r\nfrom django.utils.html import format_html\r\n"
                   'def v(request):\r\n    return format_html("<b>{}", request.GET["n"])\r\n')


def test_notes_describe_the_behaviour():
    notes = " ".join(run_op(DJ + 'def v(request):\n    return mark_safe("<b>" + request.GET["n"])\n', "mark_safe").notes)
    assert "format_html" in notes and "text" in notes
    notes = " ".join(run_op("from jinja2 import Environment\nenv = Environment()\n", "Environment").notes)
    assert "autoescape" in notes or "escape" in notes


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSALS = [
    pytest.param(DJ + 'def v(request, n):\n    return mark_safe("<p>%d:%s</p>" % (n, request.GET["q"]))\n', "mark_safe", {},
                 "not provably request data", id="integer-parameter-not-traced"),
    pytest.param(DJ + 'def v(request, name):\n    return mark_safe("<b>" + name + "</b>")\n', "mark_safe", {}, "not provably request data",
                 id="parameter-not-traced"),
    pytest.param(DJ + 'def v(request, name):\n    return mark_safe(name)\n', "mark_safe", {}, "not provably request data",
                 id="wholly-parameter-not-traced"),
    pytest.param(DJ + 'def v(request):\n    return mark_safe("<b>" + render_item(request.GET["n"]) + "</b>")\n', "mark_safe", {},
                 "not provably request data", id="developer-markup-from-a-function"),
    pytest.param(DJ + 'def v(request):\n    return mark_safe("<ul>" + "".join(request.GET.getlist("n")) + "</ul>")\n', "mark_safe", {},
                 "not provably request data", id="join-of-items"),
    pytest.param(DJ + "import bleach\n\ndef v(request):\n    return mark_safe(\"<p>\" + bleach.clean(request.GET[\"n\"]) + \"</p>\")\n", "mark_safe", {},
                 "double-encode", id="sanitiser-returning-markup"),
    pytest.param(DJ + "import bleach\n\ndef v(request):\n    return mark_safe(bleach.clean(request.GET[\"n\"]))\n", "mark_safe", {},
                 "double-encode", id="wholly-sanitised"),
    pytest.param(DJ + "from django.utils.html import escape\n\ndef v(request):\n    return mark_safe(\"<p>\" + escape(request.GET[\"n\"]) + \"</p>\")\n",
                 "mark_safe", {}, "already escaped", id="every-value-already-escaped"),
    pytest.param(DJ + "from django.utils.html import conditional_escape\n\ndef v(request):\n    return mark_safe(conditional_escape(request.GET[\"n\"]))\n",
                 "mark_safe", {}, "double-encode", id="wholly-already-escaped"),
    pytest.param(MK + "from markupsafe import escape\n\ndef v(request):\n    return Markup(escape(request.args['n']))\n", "Markup", {},
                 "double-encode", id="markup-of-escape"),
    pytest.param(DJ + 'def v(request):\n    return mark_safe(f"<p>{request.GET[\'n\']!r}</p>")\n', "mark_safe", {}, "conversion",
                 id="fstring-conversion"),
    pytest.param(DJ + 'def v(request):\n    return mark_safe(f"<p>{request.GET[\'n\']:>10}</p>")\n', "mark_safe", {}, "format spec",
                 id="fstring-format-spec"),
    pytest.param(MK + "def v(request):\n    return Markup(request.args['n'], encoding='utf-8')\n", "Markup", {},
                 "more than one argument", id="markup-with-encoding"),
    pytest.param(DJ + 'def v(request):\n    page = "<b>" + request.GET["n"]\n    log(page)\n    return mark_safe(page)\n', "mark_safe", {},
                 "not provably request data", id="local-used-twice"),
    pytest.param(DJ + 'def v(request):\n    return mark_safe(request.GET["n"])\n', "mark_safe", {"mode": "format"},
                 "nothing to format", id="format-mode-needs-a-build"),
    pytest.param(DJ + 'def format_html(*a):\n    return a\n\ndef v(request):\n    return mark_safe("<b>" + request.GET["n"])\n', "mark_safe", {},
                 "already bound", id="format-html-name-taken"),
    pytest.param(DJ + 'def v(request):\n    conditional_escape = 1\n    return mark_safe(request.GET["n"])\n', "mark_safe", {},
                 "already bound", id="conditional-escape-name-taken"),
    pytest.param(DJ + 'def v(request):\n    return mark_safe(\n        ("<b>"  # why\n         + request.GET["n"]))\n', "mark_safe", {},
                 "comments", id="comment-inside-expression"),
    pytest.param("from jinja2 import Environment\nenv = Environment(**OPTS)\n", "Environment", {}, "*args/**kwargs",
                 id="environment-double-star"),
    pytest.param("from jinja2 import Environment\nenv = Environment(autoescape=True)\n", "Environment", {}, "already enabled",
                 id="environment-already-on"),
    pytest.param("from jinja2 import Environment, select_autoescape\nenv = Environment(autoescape=select_autoescape(['html']))\n", "Environment", {},
                 "select_autoescape", id="environment-select-autoescape"),
    pytest.param("from jinja2 import Environment\nenv = Environment(autoescape=flag)\n", "Environment", {}, "not a literal",
                 id="environment-non-literal"),
    pytest.param("from flask import render_template_string, request\n\ndef f():\n    return render_template_string('<p>' + request.args['x'])\n",
                 "render_template_string", {}, "not a plain string literal", id="render-string-built-template"),
    pytest.param("from flask import render_template_string, request\n\ndef f():\n    return render_template_string('<p>{{ x }}</p>', x=request.args['x'])\n",
                 "render_template_string", {}, "autoescape already applies", id="render-string-no-safe"),
    pytest.param("from flask import render_template_string, request\n\ndef f():\n    return render_template_string('<p>{{ x|safe }}</p>', x='lit')\n",
                 "render_template_string", {}, "autoescape already applies", id="render-string-safe-on-literal-only"),
    pytest.param("from flask import render_template_string, request\n\ndef f(**ctx):\n    return render_template_string('<p>{{ x|safe }}</p>', **ctx)\n",
                 "render_template_string", {}, "not (literal_template", id="render-string-double-star"),
]


@pytest.mark.parametrize("source,call,params,reason", REFUSALS)
def test_refusals(source, call, params, reason):
    assert reason in refusal(source, call, params=params)


def test_comment_between_the_parenthesis_and_the_argument_is_refused_not_dropped():
    reason = refusal(DJ + 'def v(request):\n    return mark_safe(  # c\n        "<b>" + request.GET["n"])\n', "mark_safe")
    assert "comments" in reason


def test_comment_is_kept_when_the_call_is_only_renamed():
    out = run_op(DJ + 'def v(request):\n    return mark_safe(  # c\n        request.GET["n"])\n', "mark_safe").new_source
    assert "conditional_escape(  # c\n        request.GET[\"n\"])" in out


def test_a_literal_argument_is_not_request_data():
    assert "not provably request data" in refusal(DJ + 'def v(request):\n    return mark_safe("<b>x</b>")\n', "mark_safe")


def test_dangerous_argument_must_be_the_marked_value():
    reason = refusal(DJ + 'def v(request):\n    return mark_safe("<b>" + request.GET["n"])\n', "mark_safe", arg_index=1)
    assert "dangerous argument" in reason


def test_non_matching_call_is_not_this_operators_business():
    src = "def f(a):\n    return len(a)\n"
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    ctx = build_context(holder, make_descriptor("app.py", 2, "len", family=FAMILY))
    assert registry.get(OP).match(ctx) is None


# --------------------------------------------------------------------------------------------
# REAL behaviour
# --------------------------------------------------------------------------------------------

DJANGO_FAKE_REQUEST = ("class _Q(dict):\n    def getlist(self, k):\n        return [self[k]]\n\n"
                       "class _Req:\n    def __init__(self, v):\n        self.GET = _Q(n=v, q=v, a=v, b=v)\n        self.args = self.GET\n\n")
DRIVER = ("import sys, case\n"
          "try:\n"
          "    print('OK', repr(str(case.v(case._Req(sys.argv[1])))))\n"
          "except BaseException as exc:\n"
          "    print('ERR', type(exc).__name__)\n")


def run_case(source: str, value: str) -> str:
    holder = scratch_dir()
    (holder / "case.py").write_text(DJANGO_FAKE_REQUEST + source, encoding="utf-8")
    proc = run_python(DRIVER, holder, value)
    return proc.stdout.strip() or "STDERR " + proc.stderr.strip()[-200:]


BENIGN = ["world", "Alice B", "café ☕", "x1_2", ""]
ATTACKS = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\"><svg onload=1>", "javascript:alert(1)//'"]

BEHAVIOUR = [
    pytest.param(DJ + 'def v(request):\n    return mark_safe("<b>" + request.GET["n"] + "</b>")\n', "mark_safe", {}, id="django-concat"),
    pytest.param(DJ + 'def v(request):\n    n = request.GET["n"]\n    return mark_safe(f"<i>{n}</i>")\n', "mark_safe", {}, id="django-fstring"),
    pytest.param(DJ + 'def v(request):\n    return mark_safe("<b>%s</b>" % request.GET["n"])\n', "mark_safe", {}, id="django-percent"),
    pytest.param(DJ + 'def v(request):\n    return mark_safe(request.GET["n"])\n', "mark_safe", {}, id="django-wholly"),
    pytest.param(MK + 'def v(request):\n    return Markup("<b>" + request.args["n"] + "</b>")\n', "Markup", {}, id="markup-concat"),
    pytest.param(MK + 'def v(request):\n    return Markup(request.args["n"])\n', "Markup", {}, id="markup-wholly"),
]


@pytest.mark.parametrize("source,call,params", BEHAVIOUR)
def test_benign_output_identical_and_html_neutralised(source, call, params):
    fixed = run_op(source, call, params=params).new_source
    for value in BENIGN:
        assert run_case(source, value) == run_case(fixed, value), value
        assert run_case(fixed, value).startswith("OK")
    for attack in ATTACKS:
        original, patched = run_case(source, attack), run_case(fixed, attack)
        if "<" in attack:
            assert "<" in original                     # the original really emits raw markup
        assert "<script" not in patched and "<img" not in patched and "<svg" not in patched
        assert "&lt;" in patched or "javascript" in attack


def test_special_characters_are_escaped_exactly_once_for_every_form():
    cases = [
        (DJ + "from django.utils.html import escape\n\ndef v(request):\n    return mark_safe(\"<b>\" + escape(request.GET[\"a\"]) + request.GET[\"b\"] + \"</b>\")\n", "mark_safe"),
        (DJ + "import html\n\ndef v(request):\n    return mark_safe(\"<b>\" + html.escape(request.GET[\"a\"]) + request.GET[\"b\"] + \"</b>\")\n", "mark_safe"),
    ]
    for source, call in cases:
        fixed = run_op(source, call).new_source
        out = run_case(fixed, "a&b")
        assert out == "OK " + repr("<b>a&amp;ba&amp;b</b>"), out          # both operands encoded once, never twice
        assert "&amp;amp;" not in out


def test_conditional_escape_never_double_escapes_an_already_safe_value():
    fixed = run_op(DJ + 'def v(request):\n    return mark_safe(request.GET["n"])\n', "mark_safe").new_source
    holder = scratch_dir()
    (holder / "case.py").write_text(DJANGO_FAKE_REQUEST + fixed, encoding="utf-8")
    proc = run_python("import case\nfrom django.utils.safestring import mark_safe\n"
                      "print(case.v(case._Req(mark_safe('<b>ok</b>'))))\nprint(case.v(case._Req('<b>no</b>')))", holder)
    assert proc.stdout.split("\n")[:2] == ["<b>ok</b>", "&lt;b&gt;no&lt;/b&gt;"], proc.stderr


def test_environment_autoescape_changes_output_of_untrusted_values_only():
    source = "from jinja2 import Environment\nenv = Environment()\n\ndef v(request):\n    return env.from_string('<p>{{ x }}</p>').render(x=request.GET['n'])\n"
    fixed = run_op(source, "Environment").new_source
    assert run_case(source, "<b>x</b>") == "OK " + repr("<p><b>x</b></p>")
    assert run_case(fixed, "<b>x</b>") == "OK " + repr("<p>&lt;b&gt;x&lt;/b&gt;</p>")
    assert run_case(source, "plain") == run_case(fixed, "plain")


def test_render_template_string_safe_filter_removal():
    head = "from flask import Flask, render_template_string\napp = Flask(__name__)\n\n"
    source = head + ("def v(request):\n    with app.test_request_context():\n"
                     "        return render_template_string('<p>{{ x|safe }}</p>', x=request.GET['n'])\n")
    fixed = run_op(source, "render_template_string").new_source
    assert run_case(source, "<b>x</b>") == "OK " + repr("<p><b>x</b></p>")
    assert run_case(fixed, "<b>x</b>") == "OK " + repr("<p>&lt;b&gt;x&lt;/b&gt;</p>")
    assert run_case(source, "plain") == run_case(fixed, "plain")


# --------------------------------------------------------------------------------------------
# engine integration
# --------------------------------------------------------------------------------------------

def test_fix_engine_proposes_the_operator_with_a_whole_diff(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    src = ('from flask import Flask, render_template_string, request\nfrom markupsafe import Markup\napp = Flask(__name__)\n\n'
           '@app.route("/h")\ndef h():\n    name = request.args.get("name", "world")\n    greeting = Markup("Hello <b>" + name + "</b>")\n'
           '    return render_template_string("<p>{{ g }}</p>", g=greeting)\n')
    (root / "app.py").write_text(src, encoding="utf-8")
    line = line_of(src, "Markup(\"Hello")
    descriptor = make_descriptor("app.py", line, "Markup", family=FAMILY, arg_index=0, **call_span(src, line))
    proposal = FixEngine().propose(root, descriptor)
    assert not isinstance(proposal, NoSafeFix), proposal
    assert proposal.operator == OP
    assert '+    greeting = Markup("Hello <b>{}</b>").format(name)' in proposal.diff
    assert (root / "app.py").read_text(encoding="utf-8") == src


# --------------------------------------------------------------------------------------------
# fixture projects (multi-sink files, progressively fixed, helper deduplicated)
# --------------------------------------------------------------------------------------------

FIXTURE_ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "fix" / "escape"


def _span(text: str, line: int, call: str) -> Dict[str, int]:
    name = call.split(".")[-1]
    found = []
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Call) and node.lineno == line:
            func = node.func
            if (isinstance(func, ast.Name) and func.id == name) or (isinstance(func, ast.Attribute) and func.attr == name):
                found.append(node)
    if len(found) != 1:
        return {}
    return {"col": found[0].col_offset, "end_line": found[0].end_lineno, "end_col": found[0].end_col_offset}


@pytest.mark.parametrize("project", sorted(p.name for p in FIXTURE_ROOT.iterdir() if p.is_dir()))
def test_fixture_project_sinks(project, tmp_path):
    root = tmp_path / project
    shutil.copytree(FIXTURE_ROOT / project, root)
    expect = json.loads((root / "EXPECT.json").read_text(encoding="utf-8"))
    (root / "EXPECT.json").unlink()
    fixed = []
    for sink in expect["sinks"]:
        path = root / sink["file"]
        text = path.read_text(encoding="utf-8")
        line = line_of(text, sink["needle"])
        descriptor = make_descriptor(sink["file"], line, sink["call"], family=expect["family"],
                                     arg_index=sink.get("arg_index"), **_span(text, line, sink["call"]))
        descriptor.required_inputs = [InputSpec(name=n, role="tainted") for n in sink.get("tainted", [])]
        result = FixEngine().propose(root, descriptor)
        if sink["outcome"] == "fixed":
            assert not isinstance(result, NoSafeFix), "%s: %s" % (sink["needle"], result.reason)
            assert result.operator == OP and result.file == sink["file"]
            for needle in sink["contains"]:
                assert needle in result.diff, (needle, result.diff)
            result.apply_to(root)
            fixed.append(sink)
        else:
            assert isinstance(result, NoSafeFix), sink["needle"]
            assert sink["reason"] in result.reason, (sink["reason"], result.reason)
    assert fixed
    for py in root.rglob("*.py"):
        compile(py.read_text(encoding="utf-8"), str(py), "exec")      # every patched file still compiles
        text = py.read_text(encoding="utf-8")
        for helper in ("def _safe_literal_eval", "def _escape_format_braces", "def _safe_format"):
            assert text.count(helper) <= 1, "%s defined twice in %s" % (helper, py.name)
