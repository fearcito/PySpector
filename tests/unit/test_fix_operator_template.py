"""Tests for the ``fixed-template-with-context`` operator: exact output, formatting preservation, parse validity,
REAL behaviour (original vs fixed code rendered with Flask / Jinja2 / Django on benign and malicious input),
contract refusals, parameters and engine integration."""
from __future__ import annotations

import ast
import json
import shutil
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.findings.model import InputSpec
from pyspector.fix import registry
from pyspector.fix.engine import FixEngine
from pyspector.fix.operators.base import Edit, NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import call_span, dedent, line_of, make_descriptor, run_python, scratch_dir

OP = "fixed-template-with-context"
FAMILY = "ssti"
FLASK_HEAD = "from flask import Flask, render_template_string, request\napp = Flask(__name__)\n"


def run_op(source: str, call: str = "render_template_string", *, needle: Optional[str] = None,
           params: Optional[Dict[str, Any]] = None, raw: Optional[bytes] = None, **desc_kw: Any) -> Edit:
    src = dedent(source) if raw is None else raw.decode("utf-8")
    line = line_of(src, needle or (call.split(".")[-1] + "("))
    holder = scratch_dir()
    (holder / "app.py").write_bytes(raw if raw is not None else src.encode("utf-8"))
    ctx = build_context(holder, make_descriptor("app.py", line, call, family=FAMILY, **desc_kw))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    assert not op.postconditions(ctx, edit, validated)
    ast.parse(edit.new_source)
    return edit


def refusal(source: str, call: str = "render_template_string", **kw: Any) -> str:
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
    assert registry.validate_params(OP, {}) == {"escape": True}
    assert registry.validate_params(OP, {"escape": False}) == {"escape": False}
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"escape": "no"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"template": "x"})


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

F = "from flask import render_template_string\n\n"

EXACT = [
    pytest.param(
        F + 'def f(name):\n    return render_template_string(f"<p>{name}</p>")\n', {}, "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ name }}</p>", name=name)\n', id="fstring"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string("<p>" + name + "</p>")\n', {}, "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ name }}</p>", name=name)\n', id="concat"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string("<p>%s</p>" % name)\n', {}, "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ name }}</p>", name=name)\n', id="percent"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string("<p>{}</p>".format(name))\n', {}, "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ name }}</p>", name=name)\n', id="format"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string("<p>{who}</p>".format(who=name))\n', {},
        "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ name }}</p>", name=name)\n', id="format-keyword"),
    pytest.param(
        F + "def f(name):\n    return render_template_string('<p>' '<b>' + name)\n", {}, "render_template_string",
        F + "def f(name):\n    return render_template_string('<p><b>{{ name }}', name=name)\n", id="implicit-concat-single-quotes"),
    pytest.param(
        F + 'def f(a, b):\n    return render_template_string("<i>" + a + "</i><u>" + b + "</u>")\n', {},
        "render_template_string",
        F + 'def f(a, b):\n    return render_template_string("<i>{{ a }}</i><u>{{ b }}</u>", a=a, b=b)\n',
        id="two-values"),
    pytest.param(
        F + 'def f(name, n):\n    return render_template_string("<p>%s:%d</p>" % (name, n), k=1)\n', {},
        "render_template_string",
        F + 'def f(name, n):\n    return render_template_string("<p>{{ name }}:{{ n }}</p>", k=1, name=name, n=int(n))\n',
        id="percent-int-keeps-int-conversion"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string("<p>" + name + "</p>")\n', {"escape": False},
        "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ name|safe }}</p>", name=name)\n', id="escape-false-uses-safe"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string("<p>" + name + "</p> {{ motd }}", motd="m")\n', {},
        "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ name }}</p> {{ motd }}", motd="m", name=name)\n',
        id="existing-context-kept-first"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string("<p>" + name + "</p> {{ name }}", motd="m")\n', {},
        "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ value }}</p> {{ name }}", motd="m", value=name)\n',
        id="key-avoids-a-name-the-template-already-uses"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string("<p>" + name + "</p>", name=1)\n', {}, "render_template_string",
        F + 'def f(name):\n    return render_template_string("<p>{{ value }}</p>", name=1, value=name)\n',
        id="key-avoids-an-existing-keyword"),
    pytest.param(
        F + 'def f(request):\n    return render_template_string("<p>" + request.args.get("q", "") + "</p>")\n', {},
        "render_template_string",
        F + 'def f(request):\n    return render_template_string("<p>{{ q }}</p>", q=request.args.get("q", ""))\n',
        id="pure-request-accessor-keyed-by-parameter-name"),
    pytest.param(
        F + 'def f(request):\n    return render_template_string("<p>" + request.form["user"] + "</p>")\n', {},
        "render_template_string",
        F + 'def f(request):\n    return render_template_string("<p>{{ value }}</p>", value=request.form["user"])\n',
        id="subscript-gets-a-neutral-key"),
    pytest.param(
        F + 'HEAD = "<h1>x</h1>"\n\ndef f(name):\n    return render_template_string(HEAD + "<p>" + name + "</p>")\n', {},
        "render_template_string",
        F + 'HEAD = "<h1>x</h1>"\n\ndef f(name):\n    return render_template_string(HEAD + "<p>{{ name }}</p>", name=name)\n',
        id="module-constant-stays-in-the-template"),
    pytest.param(
        F + 'def f(name):\n    page = "<h1>Hi " + name + "</h1>"\n    return render_template_string(page, k=1)\n', {},
        "render_template_string",
        F + 'def f(name):\n    page = "<h1>Hi {{ name }}</h1>"\n    return render_template_string(page, k=1, name=name)\n',
        id="single-use-local-rewrites-the-assignment"),
    pytest.param(
        F + 'def f(name):\n    page = "<h1>Hi " + name + "</h1>"\n    other = 1\n    return render_template_string(page)\n', {},
        "render_template_string",
        F + 'def f(name):\n    page = "<h1>Hi {{ name }}</h1>"\n    other = 1\n    return render_template_string(page, name=name)\n',
        id="plain-assignment-between-is-fine"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string(\n        "<p>" + name + "</p>",\n        a=1,\n    )\n', {},
        "render_template_string",
        F + 'def f(name):\n    return render_template_string(\n        "<p>{{ name }}</p>",\n        a=1,\n        name=name,\n    )\n',
        id="multiline-trailing-comma-layout"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string(\n        "<p>" + name + "</p>"\n    )\n', {},
        "render_template_string",
        F + 'def f(name):\n    return render_template_string(\n        "<p>{{ name }}</p>",\n        name=name\n    )\n',
        id="multiline-no-trailing-comma-layout"),
    pytest.param(
        F + 'def f(name):\n    x = render_template_string("<p>" + name + "</p>")  # greet\n    return x\n', {},
        "render_template_string",
        F + 'def f(name):\n    x = render_template_string("<p>{{ name }}</p>", name=name)  # greet\n    return x\n',
        id="trailing-comment-kept"),
    pytest.param(
        F + 'def f(name):\n    return render_template_string(\n        "<ul>\\n<li>" + name + "</li>\\n</ul>\\n")\n', {},
        "render_template_string",
        F + 'def f(name):\n    return render_template_string(\n        """<ul>\n<li>{{ name }}</li>\n</ul>\n""",\n        name=name)\n',
        id="multi-line-text-becomes-triple-quoted"),
    pytest.param(
        "import flask\n\ndef f(name):\n    return flask.render_template_string('<p>' + name)\n", {}, "flask.render_template_string",
        "import flask\n\ndef f(name):\n    return flask.render_template_string('<p>{{ name }}', name=name)\n",
        id="qualified-flask-call"),
    pytest.param(
        "from flask import render_template_string as rts\n\ndef f(name):\n    return rts('<p>' + name)\n", {}, "rts",
        "from flask import render_template_string as rts\n\ndef f(name):\n    return rts('<p>{{ name }}', name=name)\n",
        id="aliased-import"),
    pytest.param(
        "from jinja2 import Template\n\ndef f(name):\n    return Template(f'<p>{name}</p>').render()\n", {}, "Template",
        "from jinja2 import Template\n\ndef f(name):\n    return Template('<p>{{ name }}</p>').render(name=name)\n",
        id="jinja-template-render-without-arguments"),
    pytest.param(
        "from jinja2 import Template\n\ndef f(name):\n    return Template('<p>' + name).render({'a': 1}, b=2)\n", {}, "Template",
        "from jinja2 import Template\n\ndef f(name):\n    return Template('<p>{{ name }}').render({'a': 1}, b=2, name=name)\n",
        id="jinja-template-positional-dict-kept"),
    pytest.param(
        "from jinja2 import Environment\n\ndef f(name):\n    return Environment().from_string('a ' + name).render(k=1)\n", {},
        "from_string",
        "from jinja2 import Environment\n\ndef f(name):\n    return Environment().from_string('a {{ name }}').render(k=1, name=name)\n",
        id="from-string-on-environment-call"),
    pytest.param(
        "from jinja2 import Environment\nenv = Environment()\n\ndef f(name):\n    return env.from_string('a ' + name).render()\n", {},
        "from_string",
        "from jinja2 import Environment\nenv = Environment()\n\ndef f(name):\n    return env.from_string('a {{ name }}').render(name=name)\n",
        id="from-string-on-module-environment"),
    pytest.param(
        "def f(app, name):\n    return app.jinja_env.from_string('a ' + name).render()\n", {}, "from_string",
        "def f(app, name):\n    return app.jinja_env.from_string('a {{ name }}').render(name=name)\n",
        id="from-string-on-flask-jinja-env"),
    pytest.param(
        "from django.template import Template, Context\n\ndef f(name):\n    return Template('<p>' + name + '</p>').render(Context({'a': 1}))\n",
        {}, "Template",
        "from django.template import Template, Context\n\ndef f(name):\n    return Template('<p>{{ name }}</p>').render(Context({'a': 1, 'name': name}))\n",
        id="django-context-literal-follows-the-quote-style"),
    pytest.param(
        "from django.template import Template, Context\n\ndef f(name):\n    return Template('<p>' + name + '</p>').render(Context({'name': 1}))\n",
        {}, "Template",
        "from django.template import Template, Context\n\ndef f(name):\n    return Template('<p>{{ value }}</p>').render(Context({'name': 1, 'value': name}))\n",
        id="django-existing-key-gets-another-name"),
    pytest.param(
        "from django.template import Template, Context\n\ndef f(name):\n    return Template('<p>' + name + '</p>').render(Context())\n",
        {}, "Template",
        "from django.template import Template, Context\n\ndef f(name):\n    return Template('<p>{{ name }}</p>').render(Context({\"name\": name}))\n",
        id="django-empty-context"),
]


@pytest.mark.parametrize("source,params,call,expected", EXACT)
def test_exact_output(source, params, call, expected):
    edit = run_op(source, call, params=params)
    assert edit.new_source == expected


def test_django_dict_literal_keeps_python_quote_style_of_existing_keys():
    out = run_op("from django.template import Template, Context\n\ndef f(name):\n    return Template('<p>' + name).render(Context({'a': 1}))\n",
                 "Template").new_source
    assert "'a': 1, \"name\": name" in out or "'a': 1, 'name': name" in out


def test_non_ascii_text_and_spans():
    src = ("from flask import render_template_string\n\n"
           "def f(name):\n    caf\u00e9 = 1; return render_template_string('<p>caf\u00e9 \u2615 ' + name + '</p>')  # \u00e9\n")
    line = line_of(src, "render_template_string('")
    edit = run_op(src, **call_span(src, line))
    assert "render_template_string('<p>caf\u00e9 \u2615 {{ name }}</p>', name=name)  # \u00e9" in edit.new_source
    assert edit.new_source.startswith("from flask")


def test_crlf_file_is_preserved_byte_for_byte_outside_the_edit():
    raw = b'from flask import render_template_string\r\n\r\ndef f(name):\r\n    return render_template_string("<p>" + name)\r\n'
    edit = run_op("", raw=raw)
    assert edit.new_source == ('from flask import render_template_string\r\n\r\ndef f(name):\r\n'
                               '    return render_template_string("<p>{{ name }}", name=name)\r\n')


def test_notes_describe_autoescape_and_syntax():
    notes = " ".join(run_op(F + 'def f(name):\n    return render_template_string("<p>" + name)\n').notes)
    assert "autoescape" in notes and "template syntax" in notes
    notes = " ".join(run_op(F + 'def f(name):\n    return render_template_string("<p>" + name)\n',
                            params={"escape": False}).notes)
    assert "|safe" in notes


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

R = F

REFUSALS = [
    pytest.param(R + 'def f(request):\n    return render_template_string(request.args.get("tpl"))\n',
                 "not built from constant text", id="template-is-request-data"),
    pytest.param(R + 'def f(tpl):\n    return render_template_string(tpl)\n', "local name assigned exactly once",
                 id="template-is-a-parameter"),
    pytest.param(R + 'def f(a, b):\n    return render_template_string(a + b)\n', "not built from constant text",
                 id="concat-without-constant-text"),
    pytest.param(R + 'def f():\n    return render_template_string("<p>hi</p>")\n', "constant string",
                 id="constant-template"),
    pytest.param(R + 'def f(x):\n    return render_template_string("{{ " + x + " }}")\n', "template {{ }} expression",
                 id="value-inside-expression"),
    pytest.param(R + 'def f(x):\n    return render_template_string("{% if " + x + " %}y{% endif %}")\n', "{% %} statement",
                 id="value-inside-statement"),
    pytest.param(R + 'def f(x):\n    return render_template_string("{# " + x + " #}")\n', "comment",
                 id="value-inside-comment"),
    pytest.param(R + 'def f(x):\n    return render_template_string("{% raw %}" + x + "{% endraw %}")\n', "raw/verbatim",
                 id="value-in-raw-block"),
    pytest.param(R + 'def f(x):\n    return render_template_string("{" + x + "}")\n', "touches a brace",
                 id="value-touches-brace"),
    pytest.param(R + 'def f(x):\n    return render_template_string("a" + x + "}")\n', "touches a brace",
                 id="value-before-closing-brace"),
    pytest.param(R + 'def f(x):\n    return render_template_string("<p>" + lookup(x) + "</p>")\n', "side effects",
                 id="impure-call-value"),
    pytest.param(R + 'def f(x):\n    return render_template_string("<p>" + next(x) + "</p>")\n', "side effects",
                 id="impure-builtin-call"),
    pytest.param(R + 'def f(x):\n    return render_template_string("<p>" + "".join(x) + "</p>")\n', "side effects",
                 id="join-call-value"),
    pytest.param(R + 'def f(x):\n    return render_template_string(f"<p>{x!r}</p>")\n', "conversion",
                 id="fstring-conversion"),
    pytest.param(R + 'def f(x):\n    return render_template_string(f"<p>{x:>10}</p>")\n', "format spec",
                 id="fstring-format-spec"),
    pytest.param(R + 'def f(x):\n    return render_template_string(f"<p>{x=}</p>")\n', "self-documenting",
                 id="fstring-equals"),
    pytest.param(R + 'def f(x):\n    return render_template_string("<p>%s</p>" % {"a": x})\n', "mapping argument",
                 id="percent-dict"),
    pytest.param(R + 'def f(x, **ctx):\n    return render_template_string("<p>" + x, **ctx)\n', "*args/**kwargs",
                 id="double-star-context"),
    pytest.param(R + 'def f(x):\n    page = "<p>" + x\n    log(page)\n    return render_template_string(page)\n',
                 "more than one place", id="local-used-twice"),
    pytest.param(R + 'def f(x):\n    page = "<p>" + x\n    page = page + "!"\n    return render_template_string(page)\n',
                 "assigned exactly once", id="local-reassigned"),
    pytest.param(R + 'def f(x):\n    page = "<p>" + x\n    if x:\n        return render_template_string(page)\n',
                 "compound statement", id="local-use-in-another-block"),
    pytest.param(R + 'def f(x):\n    page = "<p>" + x\n    print(x)\n    return render_template_string(page)\n',
                 "not plain assignments", id="statement-between"),
    pytest.param(R + 'def f(x):\n    page = "<p>" + x\n    x = "other"\n    return render_template_string(page)\n',
                 "reassigned before the sink", id="value-rebound-between"),
    pytest.param(R + 'def f(x):\n    page = "<p>" + x\n    for i in range(2):\n        render_template_string(page)\n',
                 "compound statement", id="use-inside-loop-body"),
    pytest.param(R + 'def f(x):\n    page = a = "<p>" + x\n    return render_template_string(page)\n',
                 "plain assignment", id="chained-assignment-target"),
    pytest.param("from jinja2 import Template\n\ndef f(x):\n    t = Template('<p>' + x)\n    return t.render()\n",
                 "not rendered right where it is created", id="template-object-stored"),
    pytest.param("from jinja2 import Template\n\ndef f(x, c):\n    return Template('<p>' + x).render(**c)\n",
                 "**kwargs", id="jinja-render-double-star"),
    pytest.param("def f(x, env):\n    return env.from_string('<p>' + x).render()\n", "not provably a Jinja2 environment",
                 id="from-string-unknown-environment"),
    pytest.param("from django.template import Template, Context\n\ndef f(x, c):\n    return Template('<p>' + x).render(c)\n",
                 "not a literal Context", id="django-context-variable"),
    pytest.param("from django.template import Template, Context\n\ndef f(x, d):\n    return Template('<p>' + x).render(Context(d))\n",
                 "not a dict literal", id="django-context-name"),
    pytest.param("from django.template import Template, Context\n\ndef f(x, d):\n    return Template('<p>' + x).render(Context({**d}))\n",
                 "** unpacking", id="django-dict-spread"),
    pytest.param(R + 'def f(x):\n    return render_template_string("{% if a %}x" + x)\n', "not valid Jinja2",
                 id="rewritten-template-invalid-jinja"),
    pytest.param(R + 'def f(x):\n    return render_template_string(\n        ("<p>"  # why\n         + x))\n', "comments",
                 id="comments-in-template-expression"),
]


def call_for(source: str) -> str:
    if "from_string(" in source:
        return "from_string"
    if "render_template_string(" not in source and "Template(" in source:
        return "Template"
    return "render_template_string"


@pytest.mark.parametrize("source,reason", REFUSALS)
def test_refusals(source, reason):
    assert reason in refusal(source, call_for(source))


def test_not_this_operators_business():
    src = "def f(a):\n    return len(a)\n"
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    ctx = build_context(holder, make_descriptor("app.py", 2, "len", family=FAMILY))
    assert registry.get(OP).match(ctx) is None


def test_dangerous_argument_must_be_the_template():
    src = F + 'def f(x):\n    return render_template_string("<p>" + x)\n'
    assert "dangerous argument" in refusal(src, arg_index=1)


def test_mako_and_string_template_are_not_supported_sinks():
    for src, call in (("from mako.template import Template\n\ndef f(x):\n    return Template('<p>' + x).render()\n", "Template"),
                      ("import string\n\ndef f(x):\n    return string.Template('<p>' + x).substitute()\n", "Template")):
        holder = scratch_dir()
        (holder / "app.py").write_text(src, encoding="utf-8")
        ctx = build_context(holder, make_descriptor("app.py", line_of(src, "Template("), call, family=FAMILY))
        assert registry.get(OP).match(ctx) is None


# --------------------------------------------------------------------------------------------
# REAL behaviour: render the original and the fixed module
# --------------------------------------------------------------------------------------------

DRIVER = "import sys, case\nprint(repr(case.f(sys.argv[1])))\n"

FLASK_CASE = ("from flask import Flask, render_template_string\napp = Flask(__name__)\n\n"
              "def f(name):\n    with app.test_request_context():\n        return render_template_string({expr})\n")
JINJA_CASE = "from jinja2 import Template\n\ndef f(name):\n    return Template({expr}).render()\n"
FROM_STRING_CASE = ("from jinja2 import Environment\n\ndef f(name):\n    return Environment().from_string({expr}).render()\n")
DJANGO_CASE = ("import django\nfrom django.conf import settings\n"
               "settings.configure(TEMPLATES=[{'BACKEND': 'django.template.backends.django.DjangoTemplates'}])\n"
               "django.setup()\nfrom django.template import Template, Context\n\n"
               "def f(name):\n    return Template({expr}).render(Context({}))\n")

BENIGN = ["world", "Alice B", "plain text 123", "caf\u00e9 \u2615"]
ATTACKS = ["{{ 7*7 }}", "{% for i in range(3) %}x{% endfor %}", "{{ ''.__class__.__mro__ }}", "{{ config }}"]


def run_case(source: str, value: str) -> str:
    holder = scratch_dir()
    (holder / "case.py").write_text(source, encoding="utf-8")
    proc = run_python(DRIVER, holder, value)
    return proc.stdout.strip() if proc.returncode == 0 else "ERR " + proc.stderr.strip().splitlines()[-1][:120]


@pytest.mark.parametrize("template,expr,call", [
    pytest.param(FLASK_CASE, '"<h1>Hello " + name + "</h1>"', "render_template_string", id="flask"),
    pytest.param(FLASK_CASE, 'f"<h1>Hello {name}</h1>"', "render_template_string", id="flask-fstring"),
    pytest.param(JINJA_CASE, '"<p>" + name + "</p>"', "Template", id="jinja"),
    pytest.param(FROM_STRING_CASE, '"<p>%s</p>" % name', "from_string", id="from-string"),
    pytest.param(DJANGO_CASE, '"<p>" + name + "</p>"', "Template", id="django"),
])
def test_benign_output_is_identical_and_template_syntax_is_neutralised(template, expr, call):
    source = template.replace('{expr}', expr)
    fixed = run_op(source, call, params={"escape": False}).new_source
    for value in BENIGN + ["<b>bold</b> & more"]:
        assert run_case(source, value) == run_case(fixed, value), value
        assert not run_case(fixed, value).startswith("ERR"), run_case(fixed, value)
    for attack in ATTACKS:
        original = run_case(source, attack)
        patched = run_case(fixed, attack)
        assert original != patched
        assert attack in patched, patched               # the injected syntax is rendered as plain text


def test_the_original_really_evaluates_the_payload():
    source = FLASK_CASE.replace('{expr}', '"<h1>" + name + "</h1>"')
    assert "49" in run_case(source, "{{ 7*7 }}")
    assert "&lt;class" in run_case(source, "{{ ''.__class__ }}") or "<class" in run_case(source, "{{ ''.__class__ }}")


def test_autoescape_is_applied_by_default_for_flask_and_django_but_not_plain_jinja():
    flask_src = FLASK_CASE.replace('{expr}', '"<h1>" + name + "</h1>"')
    out = run_case(run_op(flask_src).new_source, "<b>x</b>")
    assert "&lt;b&gt;x&lt;/b&gt;" in out and "<b>" not in out
    jinja_src = JINJA_CASE.replace('{expr}', '"<p>" + name + "</p>"')
    assert "<b>x</b>" in run_case(run_op(jinja_src, "Template").new_source, "<b>x</b>")
    django_src = DJANGO_CASE.replace('{expr}', '"<p>" + name + "</p>"')
    assert "&lt;b&gt;" in run_case(run_op(django_src, "Template").new_source, "<b>x</b>")


def test_local_name_form_renders_identically():
    source = ("from flask import Flask, render_template_string\napp = Flask(__name__)\n\n"
              "def f(name):\n    page = '<h1>Hello ' + name + '</h1>{{ motd }}'\n"
              "    with app.test_request_context():\n        return render_template_string(page, motd='!')\n")
    # the with-block makes the sink a compound-statement child: refused, never half-edited
    assert "compound statement" in refusal(source)
    source2 = ("from flask import Flask, render_template_string\napp = Flask(__name__)\nctx = app.test_request_context()\nctx.push()\n\n"
               "def f(name):\n    page = '<h1>Hello ' + name + '</h1>{{ motd }}'\n    return render_template_string(page, motd='!')\n")
    fixed = run_op(source2, params={"escape": False}).new_source
    for value in BENIGN:
        assert run_case(source2, value) == run_case(fixed, value)
    assert "49" in run_case(source2, "{{ 7*7 }}")
    assert "49" not in run_case(fixed, "{{ 7*7 }}")


# --------------------------------------------------------------------------------------------
# engine integration
# --------------------------------------------------------------------------------------------

def test_fix_engine_proposes_the_operator_with_a_whole_diff(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    src = FLASK_HEAD + '\n@app.route("/g")\ndef g():\n    name = request.args.get("name", "world")\n    page = "<h1>Hello " + name + "</h1>"\n    return render_template_string(page)\n'
    (root / "app.py").write_text(src, encoding="utf-8")
    line = line_of(src, "render_template_string(page)")
    descriptor = make_descriptor("app.py", line, "render_template_string", family=FAMILY, **call_span(src, line))
    proposal = FixEngine().propose(root, descriptor)
    assert not isinstance(proposal, NoSafeFix), proposal
    assert proposal.operator == OP
    assert '+    page = "<h1>Hello {{ name }}</h1>"' in proposal.diff
    assert "+    return render_template_string(page, name=name)" in proposal.diff
    assert (root / "app.py").read_text(encoding="utf-8") == src


def test_fix_engine_refuses_a_wholly_request_controlled_template(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    src = FLASK_HEAD + '\n@app.route("/r")\ndef r():\n    tpl = request.args.get("tpl", "hello")\n    return render_template_string(tpl)\n'
    (root / "app.py").write_text(src, encoding="utf-8")
    descriptor = make_descriptor("app.py", line_of(src, "render_template_string(tpl)"), "render_template_string", family=FAMILY)
    result = FixEngine().propose(root, descriptor)
    assert isinstance(result, NoSafeFix)
    assert "constant template" in result.reason or "not built from constant text" in result.reason


# --------------------------------------------------------------------------------------------
# fixture projects (multi-sink files, progressively fixed, helper deduplicated)
# --------------------------------------------------------------------------------------------

FIXTURE_ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "fix" / "template"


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
