"""Tests for the ``safe-format-values`` operator: exact output, formatting preservation, parse validity, REAL
behaviour (original vs fixed code executed on benign and malicious templates/values), contract refusals,
parameters and engine integration."""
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
from pyspector.fix.operators import format_values
from pyspector.fix.operators.base import Edit, NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import call_span, dedent, line_of, make_descriptor, run_python, scratch_dir

OP = "safe-format-values"
FAMILY = "unsafe-format"
ESC = format_values.ESCAPE_HELPER_SOURCE.rstrip("\n")
SAFE = format_values.SAFE_FORMAT_SOURCE.rstrip("\n")


def expand(text: str) -> str:
    return text.replace("<<ESC>>", ESC + "\n\n\n").replace("<<SAFE>>", SAFE + "\n\n\n")


def span_for(src: str, line: int, name: str) -> Dict[str, int]:
    """The exact span of the unique ``<x>.<name>(...)`` call starting on ``line`` (like the scanner reports it)."""
    found = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and n.lineno == line
             and isinstance(n.func, ast.Attribute) and n.func.attr == name]
    if len(found) != 1:
        return {}
    node = found[0]
    return {"col": node.col_offset, "end_line": node.end_lineno, "end_col": node.end_col_offset}


def run_op(source: str, call: str = "format", *, needle: Optional[str] = None, params: Optional[Dict[str, Any]] = None,
           raw: Optional[bytes] = None, **desc_kw: Any) -> Edit:
    src = dedent(source) if raw is None else raw.decode("utf-8")
    line = line_of(src, needle or ("." + call.split(".")[-1] + "("))
    holder = scratch_dir()
    (holder / "app.py").write_bytes(raw if raw is not None else src.encode("utf-8"))
    desc_kw.setdefault("arg_index", None)
    if not any(k in desc_kw for k in ("col", "end_line", "end_col")):
        desc_kw.update(span_for(src, line, call.split(".")[-1]))
    ctx = build_context(holder, make_descriptor("app.py", line, call, family=FAMILY, **desc_kw))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    assert not op.postconditions(ctx, edit, validated)
    ast.parse(edit.new_source)
    return edit


def refusal(source: str, call: str = "format", **kw: Any) -> str:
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
    for mode in ("escape-braces", "simple-fields", "safe-substitute"):
        assert registry.validate_params(OP, {"mode": mode}) == {"mode": mode}
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"mode": "eval"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"other": 1})


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

EXACT = [
    # -- escape-braces: constant format string + request values ------------------------------
    pytest.param(
        'def f(msg, n):\n    return ("Hi {name}: " + msg).format(name=n)\n', "format", {},
        '<<ESC>>def f(msg, n):\n    return ("Hi {name}: " + _escape_format_braces(msg)).format(name=n)\n',
        id="concat-in-parentheses"),
    pytest.param(
        'def f(x, n):\n    return f"Hi {x} {{name}}".format(name=n)\n', "format", {},
        '<<ESC>>def f(x, n):\n    return f"Hi {_escape_format_braces(x)} {{name}}".format(name=n)\n',
        id="fstring-receiver"),
    pytest.param(
        'def f(who, n):\n    return ("%s says {name}" % who).format(name=n)\n', "format", {},
        '<<ESC>>def f(who, n):\n    return ("%s says {name}" % _escape_format_braces(who)).format(name=n)\n',
        id="percent-receiver"),
    pytest.param(
        'def f(a, b, n):\n    return ("{name} " + a + " / " + b).format(name=n)\n', "format", {},
        '<<ESC>>def f(a, b, n):\n    return ("{name} " + _escape_format_braces(a) + " / " + _escape_format_braces(b)).format(name=n)\n',
        id="two-values"),
    pytest.param(
        'def f(a, n):\n    return ("{name} %d " % n + a).format(name=n)\n', "format", {},
        '<<ESC>>def f(a, n):\n    return ("{name} %d " % n + _escape_format_braces(a)).format(name=n)\n',
        id="integer-percent-value-left-alone"),
    pytest.param(
        'HEAD = "<h1>{title}</h1>"\n\ndef f(a, t):\n    return (HEAD + "|" + a).format(title=t)\n', "format", {},
        '<<ESC>>HEAD = "<h1>{title}</h1>"\n\ndef f(a, t):\n    return (HEAD + "|" + _escape_format_braces(a)).format(title=t)\n',
        id="module-constant-keeps-its-braces-meaning"),
    pytest.param(
        'def f(a, t):\n    tpl = "Hi {t}: " + a\n    return tpl.format(t=t)\n', "format", {},
        '<<ESC>>def f(a, t):\n    tpl = "Hi {t}: " + _escape_format_braces(a)\n    return tpl.format(t=t)\n',
        id="single-use-local"),
    pytest.param(
        'def f(a, t):\n    return ("Hi {t}: " + a).format_map({"t": t})\n', "format_map", {},
        '<<ESC>>def f(a, t):\n    return ("Hi {t}: " + _escape_format_braces(a)).format_map({"t": t})\n',
        id="format-map-receiver"),
    pytest.param(
        'def f(a, t):\n    return (\n        "Hi {t}: "\n        + a  # request value\n    ).format(t=t)\n', "format", {},
        '<<ESC>>def f(a, t):\n    return (\n        "Hi {t}: "\n        + _escape_format_braces(a)  # request value\n    ).format(t=t)\n',
        id="multiline-receiver-comment-kept"),
    pytest.param(
        '# caf\u00e9 \u2615\ndef f(a, t):\n    caf\u00e9 = 1; return ("\u00e9 {t}: " + a).format(t=t)  # \u00e8\n', "format", {},
        '# caf\u00e9 \u2615\n<<ESC>>def f(a, t):\n    caf\u00e9 = 1; return ("\u00e9 {t}: " + _escape_format_braces(a)).format(t=t)  # \u00e8\n',
        id="non-ascii"),
    # -- str.replace second-order -------------------------------------------------------------
    pytest.param(
        'PAGE = "<h1>{title}</h1>@@BODY@@"\n\ndef f(body):\n    html = PAGE.replace("@@BODY@@", body)\n    return html.format(title="t")\n',
        "replace", {},
        '<<ESC>>PAGE = "<h1>{title}</h1>@@BODY@@"\n\ndef f(body):\n    html = PAGE.replace("@@BODY@@", _escape_format_braces(body))\n    return html.format(title="t")\n',
        id="replace-via-local"),
    pytest.param(
        'PAGE = "<h1>{title}</h1>@@BODY@@"\n\ndef f(body):\n    return PAGE.replace("@@BODY@@", body).format(title="t")\n',
        "replace", {},
        '<<ESC>>PAGE = "<h1>{title}</h1>@@BODY@@"\n\ndef f(body):\n    return PAGE.replace("@@BODY@@", _escape_format_braces(body)).format(title="t")\n',
        id="replace-chained"),
    pytest.param(
        'def f(body):\n    html = "<h1>{title}</h1>@@BODY@@".replace("@@BODY@@", body, 1)\n    return html.format_map({"title": 1})\n',
        "replace", {},
        '<<ESC>>def f(body):\n    html = "<h1>{title}</h1>@@BODY@@".replace("@@BODY@@", _escape_format_braces(body), 1)\n    return html.format_map({"title": 1})\n',
        id="replace-with-count-and-format-map"),
    # -- simple-fields: the format string IS request data --------------------------------------
    pytest.param(
        'def f(template):\n    return template.format(name="x", n=1)\n', "format", {},
        '<<SAFE>>def f(template):\n    return _safe_format(template, (), {"name": "x", "n": 1})\n', id="keywords-only"),
    pytest.param(
        'def f(template, a, **kw):\n    return template.format(a, 1, *a, k=2, **kw)\n', "format", {},
        '<<SAFE>>def f(template, a, **kw):\n    return _safe_format(template, (a, 1, *a), {"k": 2, **kw})\n',
        id="positional-star-and-double-star"),
    pytest.param(
        'def f(template):\n    return template.format()\n', "format", {},
        '<<SAFE>>def f(template):\n    return _safe_format(template, (), {})\n', id="no-arguments"),
    pytest.param(
        'def f(template, a):\n    return template.format(a)\n', "format", {},
        '<<SAFE>>def f(template, a):\n    return _safe_format(template, (a,), {})\n', id="single-positional-tuple"),
    pytest.param(
        'def f(template, m):\n    return template.format_map(m)\n', "format_map", {},
        '<<SAFE>>def f(template, m):\n    return _safe_format(template, (), m)\n', id="format-map"),
    pytest.param(
        'def f(request):\n    return request.args["t"].format(a=1)\n', "format", {},
        '<<SAFE>>def f(request):\n    return _safe_format(request.args["t"], (), {"a": 1})\n', id="request-accessor-receiver"),
    pytest.param(
        'def f(a, t):\n    return ("Hi {t}: " + a).format(t=t)\n', "format", {"mode": "simple-fields"},
        '<<SAFE>>def f(a, t):\n    return _safe_format(("Hi {t}: " + a), (), {"t": t})\n', id="explicit-simple-fields"),
    # -- safe-substitute (explicit opt-in) --------------------------------------------------------
    pytest.param(
        'def f(template):\n    return template.format(name="x")\n', "format", {"mode": "safe-substitute"},
        'import string\ndef f(template):\n    return string.Template(template).safe_substitute({"name": "x"})\n',
        id="substitute-adds-import"),
    pytest.param(
        'import string\n\ndef f(template, kw):\n    return template.format(**kw)\n', "format", {"mode": "safe-substitute"},
        'import string\n\ndef f(template, kw):\n    return string.Template(template).safe_substitute({**kw})\n',
        id="substitute-double-star"),
    pytest.param(
        'import string as s\n\ndef f(template, m):\n    return template.format_map(m)\n', "format_map",
        {"mode": "safe-substitute"},
        'import string as s\n\ndef f(template, m):\n    return s.Template(template).safe_substitute(m)\n',
        id="substitute-format-map-aliased-import"),
]


@pytest.mark.parametrize("source,call,params,expected", EXACT)
def test_exact_output(source, call, params, expected):
    needle = "return PAGE.replace(" if "return PAGE.replace(" in source else None
    edit = run_op(source, call, params=params, needle=needle if needle else (
        ".replace(" if call == "replace" else None))
    assert edit.new_source == expand(expected)


def test_helper_goes_after_docstring_and_imports_once_for_two_sinks():
    src = '"""Doc."""\nimport os\n\nV = 1\n\ndef f(a, t):\n    return ("{t} " + a).format(t=t)\n\ndef g(b, t):\n    return ("{t} " + b).format(t=t)\n'
    first = run_op(src, needle='+ a)').new_source
    assert first.startswith('"""Doc."""\nimport os\n\n\ndef _escape_format_braces')
    holder = scratch_dir()
    (holder / "app.py").write_text(first, encoding="utf-8")
    ctx = build_context(holder, make_descriptor("app.py", line_of(first, "+ b)"), "format", family=FAMILY, arg_index=None))
    op = registry.get(OP)
    second = op.apply(op.match(ctx), registry.validate_params(OP, {})).new_source
    assert second.count("def _escape_format_braces") == 1 and second.count("_escape_format_braces(") == 3


def test_helper_name_clash_refuses():
    src = 'def _escape_format_braces(x):\n    return x\n\ndef f(a, t):\n    return ("{t} " + a).format(t=t)\n'
    assert "already defined differently" in refusal(src, needle='+ a)')


def test_crlf_is_preserved():
    raw = b'def f(a, t):\r\n    return ("{t} " + a).format(t=t)\r\n'
    out = run_op("", raw=raw).new_source
    assert out.endswith('    return ("{t} " + _escape_format_braces(a)).format(t=t)\r\n')
    assert out.count("\r\n") >= 3 and "\n" not in out.replace("\r\n", "")


def test_notes_describe_the_behaviour():
    notes = " ".join(run_op('def f(a, t):\n    return ("{t} " + a).format(t=t)\n').notes)
    assert "brace-escaped" in notes
    notes = " ".join(run_op('def f(tpl):\n    return tpl.format(a=1)\n').notes)
    assert "ValueError" in notes and "attribute" in notes


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSALS = [
    pytest.param('def f(t):\n    return t.translate(TABLE)\n', "translate", {}, "translate", id="translate-sink"),
    pytest.param('def f(a, t):\n    return ("{t}" + a).format(t=t)\n', "format", {"arg_index": 0}, "value, not the format string",
                 id="tainted-value-argument"),
    pytest.param('def f(a, t):\n    return ("{t}" + a).format(t=t)\n', "format", {"arg_keyword": "t"}, "value, not the format string",
                 id="tainted-keyword-argument"),
    pytest.param('def f(a):\n    return "Hello {name}".format(name=a)\n', "format", {}, "constant", id="constant-format-string"),
    pytest.param('TPL = "Hello {name}"\n\ndef f(a):\n    return TPL.format(name=a)\n', "format", {}, "constant",
                 id="module-constant-format-string"),
    pytest.param('def f(a, t):\n    return ("{" + a + "}").format(t=t)\n', "format", {}, "inside a format field",
                 id="value-is-a-field-name"),
    pytest.param('def f(a, t):\n    return ("{t:" + a + "}").format(t=t)\n', "format", {}, "inside a format field",
                 id="value-is-a-format-spec"),
    pytest.param('def f(a, t):\n    return ("{t} }" + a).format(t=t)\n', "format", {}, "inside a format field",
                 id="lone-closing-brace-before"),
    pytest.param('def f(a, t):\n    return (a + "{t").format(t=t)\n', "format", {}, "not a valid format string",
                 id="unterminated-field-after"),
    pytest.param('def f(a, t):\n    return (f"{a!r} {{t}}").format(t=t)\n', "format", {"mode": "escape-braces"}, "conversion",
                 id="fstring-conversion-explicit-escape"),
    pytest.param('def f(a, t):\n    return ("{t} " + a).format(t=t  # c\n    )\n', "format", {"mode": "simple-fields"}, "comments",
                 id="simple-fields-comment-in-call"),
    pytest.param('def f(tpl):\n    return tpl.format(a=1)\n', "format", {"mode": "escape-braces"}, "nothing constant to protect",
                 id="escape-braces-needs-a-build"),
    pytest.param('def f(a):\n    tpl = "{x} " + a\n    log(tpl)\n    return tpl.format(x=1)\n', "format", {"mode": "escape-braces"},
                 "nothing constant to protect", id="local-used-twice-is-not-a-build"),
    pytest.param('def f(request):\n    tpl = request.args.get("t", "Welcome {user.name}")\n    return tpl.format(user=1)\n', "format", {},
                 "attribute/index access", id="own-template-uses-attributes"),
    pytest.param('def f(request):\n    tpl = request.args.get("t") or "{items[0]}"\n    return tpl.format(items=[1])\n', "format", {},
                 "attribute/index access", id="own-template-uses-index"),
    pytest.param('def f(request):\n    tpl = request.args.get("t", "{v:{w}}")\n    return tpl.format(v=1, w=2)\n', "format", {},
                 "nested format spec", id="own-template-uses-nested-spec"),
    pytest.param('def f(tpl):\n    return tpl.format(1)\n', "format", {"mode": "safe-substitute"}, "positional",
                 id="substitute-positional"),
    pytest.param('def f(request):\n    tpl = request.args.get("t", "Hello {name}")\n    return tpl.format(name=1)\n', "format",
                 {"mode": "safe-substitute"}, "uses {} fields", id="substitute-own-braces"),
    pytest.param('def f(tpl, a):\n    return tpl.format(name=a)\n', "format", {"mode": "escape-braces"}, "nothing constant",
                 id="escape-braces-on-parameter"),
    pytest.param('import string\n\ndef f(tpl):\n    string = 1\n    return tpl.format(a=1)\n', "format", {"mode": "safe-substitute"},
                 "already bound", id="substitute-import-conflict"),
    # -- str.replace -------------------------------------------------------------------------------
    pytest.param('P = "{a}@@B@@"\n\ndef f(b):\n    return P.replace(b, "x").format(a=1)\n', "replace", {"arg_index": 0},
                 "SEARCH string", id="replace-search-string"),
    pytest.param('P = "{a}@@B@@"\n\ndef f(b):\n    return P.replace("@@B@@", b)\n', "replace", {}, "does not flow into a format",
                 id="replace-without-consumer"),
    pytest.param('P = "{a}@@B@@"\n\ndef f(b):\n    h = P.replace("@@B@@", b)\n    return h\n', "replace", {},
                 "used other than as a format string", id="replace-result-returned-raw"),
    pytest.param('P = "{a}@@B@@"\n\ndef f(b):\n    h = P.replace("@@B@@", b)\n    log(h)\n    return h.format(a=1)\n', "replace", {},
                 "used other than as a format string", id="replace-result-also-used-raw"),
    pytest.param('P = "{a}@@B@@"\n\ndef f(b):\n    return P.replace("@@B@@", b).upper()\n', "replace", {}, "not as a format string",
                 id="replace-result-other-method"),
    pytest.param('from flask import render_template_string\nP = "{{ a }}@@B@@"\n\ndef f(b):\n    h = P.replace("@@B@@", b)\n    return render_template_string(h)\n',
                 "replace", {}, "template engine", id="replace-consumed-by-a-template-engine"),
    pytest.param('P = "{a[@@B@@]}"\n\ndef f(b):\n    return P.replace("@@B@@", b).format(a=[1])\n', "replace", {}, "inside a format field",
                 id="placeholder-inside-a-field"),
    pytest.param('def f(p, b):\n    return p.replace("@@B@@", b).format(a=1)\n', "replace", {}, "not a visible constant",
                 id="replace-template-not-visible"),
    pytest.param('P = "{a}"\n\ndef f(b):\n    return P.replace("@@B@@", b).format(a=1)\n', "replace", {}, "does not occur",
                 id="placeholder-missing"),
    pytest.param('P = "{a}@@B@@"\n\ndef f(b, o):\n    return P.replace(o, b).format(a=1)\n', "replace", {}, "non-empty string literal",
                 id="placeholder-not-literal"),
    pytest.param('P = "{a}@@B@@"\n\ndef f():\n    return P.replace("@@B@@", "x").format(a=1)\n', "replace", {}, "constant",
                 id="replacement-constant"),
    pytest.param('P = "{a}@@B@@"\n\ndef f(b):\n    return P.replace(old="@@B@@", new=b).format(a=1)\n', "replace", {}, "plain positional",
                 id="replace-keywords"),
    pytest.param('P = "{a}@@B@@"\n\ndef f(b):\n    return P.replace("@@B@@", b).format(a=1)\n', "replace", {"mode": "simple-fields"},
                 "does not apply to a str.replace", id="replace-with-wrong-mode"),
]


@pytest.mark.parametrize("source,call,kwargs,reason", REFUSALS)
def test_refusals(source, call, kwargs, reason):
    desc_kw = {k: v for k, v in kwargs.items() if k in ("arg_index", "arg_keyword")}
    params = {k: v for k, v in kwargs.items() if k not in desc_kw}
    needle = None
    if call == "translate":
        needle = ".translate("
    assert reason in refusal(source, call, params=params, needle=needle, **desc_kw)


def test_integer_only_values_have_nothing_to_escape():
    reason = refusal('def f(n, t):\n    return ("{t} %d" % n + "!").format(t=t)\n', needle=".format(")
    assert "constant" in reason or "nothing" in reason


def test_a_non_format_call_is_not_this_operators_business():
    src = "def f(a):\n    return len(a)\n"
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    ctx = build_context(holder, make_descriptor("app.py", 2, "len", family=FAMILY))
    assert registry.get(OP).match(ctx) is None


# --------------------------------------------------------------------------------------------
# REAL behaviour
# --------------------------------------------------------------------------------------------

DRIVER = (
    "import sys, case\n"
    "try:\n"
    "    print('OK', repr(case.f(sys.argv[1])))\n"
    "except BaseException as exc:\n"
    "    print('ERR', type(exc).__name__)\n"
)

PRELUDE = "class U:\n    name = 'alice'\n    secret = 'S3CRET'\n\nu = U()\n"


def run_case(source: str, value: str) -> str:
    holder = scratch_dir()
    (holder / "case.py").write_text(source, encoding="utf-8")
    proc = run_python(DRIVER, holder, value)
    return proc.stdout.strip() or "STDERR " + proc.stderr.strip()[-200:]


def fixed_of(source: str, call: str = "format", params: Optional[Dict[str, Any]] = None, needle: Optional[str] = None) -> str:
    return run_op(source, call, params=params, needle=needle).new_source


@pytest.mark.parametrize("value", ["plain", "caf\u00e9 \u2615", "with <b>html</b> & more", "100%", "a b  c", ""])
def test_escape_braces_is_identical_for_values_without_braces(value):
    src = PRELUDE + 'def f(x):\n    return ("Hi {u.name}: " + x + " ({u.secret})").format(u=u)\n'
    fixed = fixed_of(src, needle='.format(u=u)')
    assert run_case(src, value) == run_case(fixed, value)
    assert run_case(src, value).startswith("OK")


@pytest.mark.parametrize("payload", ["{u.secret}", "{u.__class__.__name__}", "{u.__class__.__init__.__globals__}", "{0}", "{", "}"])
def test_escape_braces_neutralises_format_injection(payload):
    src = PRELUDE + 'def f(x):\n    return ("Hi {u.name}: " + x).format(u=u)\n'
    fixed = fixed_of(src, needle='.format(u=u)')
    original = run_case(src, payload)
    patched = run_case(fixed, payload)
    assert original != patched
    assert patched == "OK " + repr("Hi alice: " + payload)          # the value is formatted as its own text
    if payload == "{u.secret}":
        assert "S3CRET" in original and "S3CRET" not in patched.replace(payload, "")


def test_escape_braces_applies_to_f_string_percent_and_local_forms_the_same_way():
    templates = [
        'def f(x):\n    return f"Hi {u.name}: {x}".format(u=u)\n'.replace("{u.name}", "{{u.name}}"),
        'def f(x):\n    return ("Hi {u.name}: %s" % x).format(u=u)\n',
        'def f(x):\n    tpl = "Hi {u.name}: " + x\n    return tpl.format(u=u)\n',
        'def f(x):\n    return ("Hi {u.name}: {}".format(x)).format(u=u)\n',
    ]
    for body in templates[:3]:
        src = PRELUDE + body
        fixed = fixed_of(src, needle=".format(u=u)")
        assert run_case(fixed, "{u.secret}").startswith("OK") and "S3CRET" not in run_case(fixed, "{u.secret}").replace("{u.secret}", "")
        assert run_case(src, "bob") == run_case(fixed, "bob")


def test_replace_second_order_is_neutralised():
    src = PRELUDE + 'PAGE = "<h1>{u.name}</h1>@@BODY@@"\n\ndef f(body):\n    html = PAGE.replace("@@BODY@@", body)\n    return html.format(u=u)\n'
    fixed = fixed_of(src, "replace", needle=".replace(")
    assert run_case(src, "hello") == run_case(fixed, "hello")
    assert "S3CRET" in run_case(src, "{u.secret}")
    assert run_case(fixed, "{u.secret}") == "OK " + repr("<h1>alice</h1>{u.secret}")


SIMPLE_BENIGN = ["Hello {name}", "{0} and {1}", "{} {}", "{{literal}} {name}", "{name!r} {n:05d}", "{n:>6}|{name!s}", "no fields",
                 "{name:*^20}", "{n:x}"]


@pytest.mark.parametrize("template", SIMPLE_BENIGN)
def test_simple_fields_matches_str_format_for_plain_templates(template):
    src = "def f(t):\n    return t.format('a', 'b', name='bob', n=42)\n"
    fixed = fixed_of(src, needle=".format(")
    assert run_case(src, template) == run_case(fixed, template)


@pytest.mark.parametrize("template", ["{missing}", "{5}", "{} {name} {}", "{0} {}", "{} {0}", "{", "}", "{name"])
def test_simple_fields_fails_like_str_format_for_bad_templates(template):
    src = "def f(t):\n    return t.format('a', name='bob')\n"
    fixed = fixed_of(src, needle=".format(")
    original, patched = run_case(src, template), run_case(fixed, template)
    assert original.startswith("ERR") and patched.startswith("ERR")
    assert original == patched


@pytest.mark.parametrize("payload", ["{u.secret}", "{u.__class__}", "{u.__class__.__init__.__globals__[os]}", "{items[0]}",
                                     "{name:{width}}", "{name!x}", "{name:9999999}", "{u.name.upper}"])
def test_simple_fields_rejects_what_makes_format_dangerous(payload):
    src = PRELUDE + "def f(t):\n    return t.format(u=u, name='bob', width=3, items=[1])\n"
    fixed = fixed_of(src, needle=".format(")
    assert "S3CRET" in run_case(src, "{u.secret}")
    assert run_case(fixed, payload) == "ERR ValueError"


def test_simple_fields_format_map_uses_item_lookup_like_format_map():
    src = ("import collections\n\ndef f(t):\n    m = collections.defaultdict(lambda: '<none>', a='1')\n"
           "    return t.format_map(m)\n")
    fixed = fixed_of(src, "format_map", needle=".format_map(")
    for template in ("{a} {zzz}", "plain", "{a!r}"):
        assert run_case(src, template) == run_case(fixed, template)
    assert run_case(fixed, "{zzz}") == "OK '<none>'"


def test_safe_substitute_blocks_attribute_traversal():
    src = PRELUDE + "def f(t):\n    return t.format(u=u, name='bob')\n"
    fixed = fixed_of(src, params={"mode": "safe-substitute"}, needle=".format(")
    assert "string.Template(t).safe_substitute" in fixed
    assert run_case(fixed, "Hi $name") == "OK 'Hi bob'"
    assert run_case(fixed, "Hi ${name}!") == "OK 'Hi bob!'"
    assert "S3CRET" not in run_case(fixed, "{u.secret} $u.secret")
    assert run_case(fixed, "$unknown stays") == "OK '$unknown stays'"


# --------------------------------------------------------------------------------------------
# engine integration
# --------------------------------------------------------------------------------------------

def test_fix_engine_proposes_the_operator_with_a_whole_diff(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    src = ('from flask import Flask, request\napp = Flask(__name__)\n\n@app.route("/b")\ndef b():\n'
           '    msg = request.args.get("m", "hi")\n    return ("Welcome {name}: " + msg).format(name="alice")\n')
    (root / "app.py").write_text(src, encoding="utf-8")
    line = line_of(src, ".format(")
    descriptor = make_descriptor("app.py", line, "format", family=FAMILY, arg_index=None, **call_span(src, line))
    proposal = FixEngine().propose(root, descriptor)
    assert not isinstance(proposal, NoSafeFix), proposal
    assert proposal.operator == OP
    assert '+    return ("Welcome {name}: " + _escape_format_braces(msg)).format(name="alice")' in proposal.diff
    assert (root / "app.py").read_text(encoding="utf-8") == src


# --------------------------------------------------------------------------------------------
# fixture projects (multi-sink files, progressively fixed, helper deduplicated)
# --------------------------------------------------------------------------------------------

FIXTURE_ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "fix" / "format_values"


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


def test_fix_engine_accepts_an_edit_that_lands_on_the_local_assignment(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    src = ('from flask import request\n\ndef b():\n    msg = request.args.get("m", "hi")\n'
           '    tpl = "Welcome {name}: " + msg\n    return tpl.format(name="alice")\n')
    (root / "app.py").write_text(src, encoding="utf-8")
    line = line_of(src, "tpl.format(")
    descriptor = make_descriptor("app.py", line, "tpl.format", family=FAMILY, arg_index=None, **call_span(src, line))
    proposal = FixEngine().propose(root, descriptor)
    assert not isinstance(proposal, NoSafeFix), proposal
    assert '+    tpl = "Welcome {name}: " + _escape_format_braces(msg)' in proposal.diff
    assert '    return tpl.format(name="alice")' in proposal.diff and "+    return tpl.format" not in proposal.diff
