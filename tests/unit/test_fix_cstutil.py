"""LibCST helpers: spans (byte vs character columns), call location, imports, argument removal,
string-build decomposition and literal quoting."""
from __future__ import annotations

import ast

import libcst as cst
import pytest

from pyspector.fix import cstutil
from pyspector.fix.cstutil import (
    ImportConflict,
    NotStringBuild,
    SpanError,
    StringFormError,
    analyze_string_build,
    detect_string_form,
    parse_source,
)


def expr(code: str) -> cst.BaseExpression:
    return cst.parse_expression(code)


def parts(code: str):
    build = analyze_string_build(expr(code))
    return [(p.kind, p.text if p.kind == "lit" else cst.Module([]).code_for_node(p.node), p.conversion)
            for p in build.parts]


# -- parsing and spans -----------------------------------------------------------------------

def test_parse_roundtrip_bom_crlf_encoding():
    raw = b"\xef\xbb\xbf# -*- coding: utf-8 -*-\r\nx = 1\r\n"
    ps = parse_source(raw)
    assert ps.encoding == "utf-8-sig"
    assert ps.text.encode(ps.encoding) == raw
    latin = "# -*- coding: latin-1 -*-\nx = 'é'\n".encode("latin-1")
    pl = parse_source(latin)
    assert pl.text.encode(pl.encoding) == latin


def test_parse_error_is_valueerror():
    with pytest.raises(ValueError, match="cannot parse"):
        parse_source("def (:\n")


def test_byte_and_char_columns_convert():
    ps = parse_source('s = "café"; f(1)\n')
    call, span = ps.calls()[0]
    # character column of "f(" is 12, byte column is 13 (the e-acute takes two bytes)
    pos = ps._positions()[call]
    assert pos.start.column == 12 and span.col == 13
    assert ps.char_col(1, span.col) == 12
    assert ps.char_col(1, 0) == 0 and ps.char_col(1, 10_000) == len(ps.lines[0])
    tree = ast.parse(ps.text)
    node = next(n for n in ast.walk(tree) if isinstance(n, ast.Call))
    assert (span.line, span.col, span.end_line, span.end_col) == (node.lineno, node.col_offset,
                                                                  node.end_lineno, node.end_col_offset)


def test_span_overlap_and_containment():
    a = cstutil.Span(1, 0, 1, 10)
    b = cstutil.Span(1, 5, 1, 8)
    c = cstutil.Span(1, 10, 1, 12)
    assert a.contains(b) and a.overlaps(b) and not a.contains(c) and not a.overlaps(c)


# -- locate_call -----------------------------------------------------------------------------

def test_locate_call_tiers_and_ambiguity():
    ps = parse_source("x = f(1); g(2)\nh(\n  3)\n")
    assert ps.code_for(cstutil.locate_call(ps, 2)).startswith("h(")
    assert ps.code_for(cstutil.locate_call(ps, 3)).startswith("h(")    # covers the line
    with pytest.raises(SpanError, match="ambiguous"):
        cstutil.locate_call(ps, 1)
    _, span_g = ps.calls()[1]
    assert ps.code_for(cstutil.locate_call(ps, 1, span_g.col, span_g.end_line, span_g.end_col)) == "g(2)"
    assert ps.code_for(cstutil.locate_call(ps, 1, accept=lambda c: c.func.value == "g")) == "g(2)"
    with pytest.raises(SpanError, match="no acceptable"):
        cstutil.locate_call(ps, 99)


def test_find_node_by_span_uses_byte_columns():
    ps = parse_source('x = "caf\u00e9"; y = foo(1, "\u00e9")\n')
    call, span = ps.calls()[0]
    assert cstutil.find_node_by_span(ps, span, (cst.Call,)) is call
    arg_span = ps.span(call.args[1].value)
    node = cstutil.find_node_by_span(ps, arg_span)
    assert isinstance(node, cst.SimpleString) and node.evaluated_value == "\u00e9"
    assert [n for n in cstutil.find_nodes_by_span(ps, span, (cst.BaseExpression,))][0] is call
    with pytest.raises(SpanError):
        cstutil.find_node_by_span(ps, cstutil.Span(1, 0, 1, 3), (cst.Call,))


def test_locate_call_nested_same_line_is_ambiguous_without_columns():
    ps = parse_source("outer(inner(1))\n")
    with pytest.raises(SpanError):
        cstutil.locate_call(ps, 1)
    _, inner = [c for c in ps.calls() if c[0].func.value == "inner"][0]
    got = cstutil.locate_call(ps, 1, inner.col, inner.end_line, inner.end_col)
    assert got.func.value == "inner"


# -- qualified names and imports -------------------------------------------------------------

def test_imported_name_resolves_aliases_and_rejects_shadowing():
    ps = parse_source(
        "import os\nimport subprocess as sp\nfrom os import system as sysc\n"
        "def f(os2, subprocess):\n    os.system('a'); sp.run('b'); sysc('c'); subprocess.run('d'); run('e')\n")
    names = {ps.code_for(c.func): ps.imported_name(c.func) for c, _ in ps.calls()}
    assert names["os.system"] == "os.system"
    assert names["sp.run"] == "subprocess.run"
    assert names["sysc"] == "os.system"
    assert names["subprocess.run"] is None            # a parameter shadows the module
    assert names["run"] is None
    shadow = parse_source("def f(os):\n    os.system('a')\n")
    assert shadow.imported_name(shadow.calls()[0][0].func) is None


def test_is_builtin_detects_shadowing():
    ps = parse_source("def f(str):\n    str(1)\ndef g():\n    str(2)\n")
    f_call, g_call = [c for c, _ in ps.calls()]
    assert not ps.is_builtin(f_call.func)
    assert ps.is_builtin(g_call.func)


def test_plan_module_import_reuse_alias_new_and_conflict():
    ps = parse_source("import os\n\ndef f():\n    os.system('x')\n")
    call = ps.calls()[0][0]
    assert cstutil.plan_module_import(ps, "subprocess", call) == cstutil.ImportPlan("subprocess", True)
    ps2 = parse_source("import subprocess as sp\n\ndef f():\n    sp.run('x')\n")
    assert cstutil.plan_module_import(ps2, "subprocess", ps2.calls()[0][0]) == cstutil.ImportPlan("sp", False)
    ps3 = parse_source("import subprocess\n\ndef f():\n    subprocess.run('x')\n")
    assert cstutil.plan_module_import(ps3, "subprocess", ps3.calls()[0][0]) == cstutil.ImportPlan("subprocess", False)
    ps4 = parse_source("subprocess = object()\n\ndef f():\n    subprocess.run('x')\n")
    with pytest.raises(ImportConflict):
        cstutil.plan_module_import(ps4, "subprocess", ps4.calls()[0][0])
    ps5 = parse_source("import subprocess as sp\n\ndef f(sp):\n    sp.run('x')\n")
    # the alias is shadowed by a parameter and plain 'subprocess' is free: a new plain import is needed
    assert cstutil.plan_module_import(ps5, "subprocess", ps5.calls()[0][0]) == cstutil.ImportPlan("subprocess", True)


@pytest.mark.parametrize("src,expected", [
    ('x = 1\n', 'import subprocess\nx = 1\n'),
    ('"""doc"""\nx = 1\n', '"""doc"""\nimport subprocess\nx = 1\n'),
    ('"""doc"""\nfrom __future__ import annotations\nx = 1\n',
     '"""doc"""\nfrom __future__ import annotations\nimport subprocess\nx = 1\n'),
    ('import os\nimport sys\n\n\nx = 1\n', 'import os\nimport sys\nimport subprocess\n\n\nx = 1\n'),
    ('#!/usr/bin/env python\n# comment\nimport os\nx = 1\n',
     '#!/usr/bin/env python\n# comment\nimport os\nimport subprocess\nx = 1\n'),
    ('# leading\nx = 1\n', 'import subprocess\n# leading\nx = 1\n'),
    ('import subprocess\nx = 1\n', 'import subprocess\nx = 1\n'),
    ('', 'import subprocess\n'),
])
def test_add_module_import_placement_and_idempotence(src, expected):
    out = cstutil.add_module_import(cst.parse_module(src), "subprocess").code
    # a leading comment belongs to the module header only when separated by a blank line; accept both shapes
    assert out == expected or out == expected.replace("import subprocess\n# leading\n", "# leading\nimport subprocess\n")
    again = cstutil.add_module_import(cst.parse_module(out), "subprocess").code
    assert again == out


HELPER = 'def helper(v):\n    return v\n'


def test_add_module_function_spacing_and_idempotence_and_conflict():
    mod = cst.parse_module("import os\n\nx = 1\n")
    out = cstutil.add_module_function(mod, HELPER).code
    assert out == "import os\n\n\ndef helper(v):\n    return v\n\n\nx = 1\n"
    assert cstutil.add_module_function(cst.parse_module(out), HELPER).code == out
    with pytest.raises(ImportConflict):
        cstutil.add_module_function(cst.parse_module("helper = 3\n"), HELPER)
    with pytest.raises(ImportConflict):
        cstutil.add_module_function(cst.parse_module("def helper(v):\n    return 1\n"), HELPER)
    with pytest.raises(ValueError):
        cstutil.add_module_function(cst.parse_module(""), "x = 1\n")
    only = cstutil.add_module_function(cst.parse_module(""), HELPER).code
    ast.parse(only)


def test_module_binds():
    mod = cst.parse_module("import a.b\nimport c as d\nfrom e import f as g, h\nx = 1\ndef fn(): pass\nclass K: pass\n")
    for name in ("a", "d", "g", "h", "x", "fn", "K"):
        assert cstutil.module_binds(mod, name), name
    for name in ("b", "c", "f", "e", "y"):
        assert not cstutil.module_binds(mod, name), name


# -- replace / comments / remove_arg ---------------------------------------------------------

def test_replace_node_preserves_everything_else():
    src = "x = 1  # keep\ny = f(a,   b)  # also\n"
    ps = parse_source(src)
    call = ps.calls()[0][0]
    out = cstutil.replace_node(ps.module, call, cst.parse_expression("g(1)")).code
    assert out == "x = 1  # keep\ny = g(1)  # also\n"
    with pytest.raises(KeyError):
        cstutil.replace_node(ps.module, cst.parse_expression("zzz"), cst.Name("q"))


def test_comments_in():
    node = expr('("a"  # one\n  + b  # two\n)')
    assert cstutil.comments_in(node) == ["# one", "# two"]
    assert cstutil.comments_in(expr('"a # not a comment" + b')) == []


@pytest.mark.parametrize("call,pos,expected", [
    ("f(a, shell=True)", 1, "f(a)"),
    ("f(shell=True, a=1)", 0, "f(a=1)"),
    ("f(a, shell=True, b=2)", 1, "f(a, b=2)"),
    ("f(a,\n  shell=True,\n  b=2)", 1, "f(a,\n  b=2)"),
    ("f(\n    a,\n    shell=True,\n)", 1, "f(\n    a,\n)"),
    ("f(\n    a,\n    shell=True\n)", 1, "f(\n    a\n)"),
    ("f(shell=True)", 0, "f()"),
])
def test_remove_arg_keeps_punctuation_and_layout(call, pos, expected):
    node = expr(call)
    new = node.with_changes(args=cstutil.remove_arg(node.args, pos))
    assert cst.Module([]).code_for_node(new) == expected
    ast.parse(expected)


def test_get_arg_and_helpers():
    call = expr("f(a, b, k=1, *rest)")
    assert cstutil.has_star_args(call)
    assert cstutil.get_arg(call, 0)[0] == 0
    assert cstutil.get_arg(call, 3) is None   # cannot index past a star argument reliably
    call2 = expr("f(a, b, k=1)")
    assert cstutil.get_arg(call2, 1)[0] == 1
    assert cstutil.get_arg(call2, 5) is None
    assert cstutil.get_arg(call2, 0, "k")[0] == 2
    assert list(cstutil.keyword_args(call2)) == ["k"]
    assert len(cstutil.positional_args(call2)) == 2


# -- literals --------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "", "plain", "it's", 'say "hi"', "back\\slash", "tab\tnew\nline\r", "\x00\x01\x7f", "café", "☃ snow",
    "\U0001f600", "mixed '\" quotes", "  sep", "{braces} %s",
])
@pytest.mark.parametrize("quote", ["'", '"'])
def test_py_string_literal_roundtrips(text, quote):
    for encoding in ("utf-8", "ascii", "latin-1"):
        literal = cstutil.py_string_literal(text, quote, encoding)
        assert ast.literal_eval(literal) == text
        literal.encode(encoding)             # always writable in the file's encoding
        assert literal[0] == quote == literal[-1]


def test_py_string_literal_keeps_printable_non_ascii():
    assert cstutil.py_string_literal("café", '"') == '"café"'
    assert cstutil.py_string_literal("café", '"', "ascii") == '"caf\\xe9"'
    with pytest.raises(ValueError):
        cstutil.py_string_literal("x", "`")


def test_add_chain_and_parenthesize():
    chain = cstutil.add_chain([cstutil.string_node("a "), expr("x or y"), expr("z")])
    assert cst.Module([]).code_for_node(chain) == '"a " + (x or y) + z'
    already = expr("(x or y)")
    assert cstutil.parenthesize_operand(already) is already
    with pytest.raises(ValueError):
        cstutil.add_chain([])


# -- string-build decomposition --------------------------------------------------------------

def test_fstring_parts_and_escapes():
    assert parts('f"ping {host} -c {n}"') == [("lit", "ping ", "none"), ("expr", "host", "str"),
                                              ("lit", " -c ", "none"), ("expr", "n", "str")]
    build = analyze_string_build(expr('f"a\\tb {{x}} {y}"'))
    assert build.parts[0].text == "a\tb {x} "
    assert build.kind == "f-string"
    raw = analyze_string_build(expr('rf"a\\d {y}"'))
    assert raw.parts[0].text == "a\\d "
    assert analyze_string_build(expr("f'''multi\nline {y}'''")).parts[0].text == "multi\nline "


def test_fstring_literal_interpolations_merge():
    build = analyze_string_build(expr("f\"ls {'-l'} {3} {x}\""))
    assert [p.kind for p in build.parts] == ["lit", "expr"]
    assert build.parts[0].text == "ls -l 3 "


def test_concat_chain_and_nesting():
    assert parts('"a " + b + " c"') == [("lit", "a ", "none"), ("expr", "b", "none"), ("lit", " c", "none")]
    assert parts('"a " + (b + "c")') == [("lit", "a ", "none"), ("expr", "b", "none"), ("lit", "c", "none")]
    # a numeric-looking sum with no constant text is opaque, not flattened
    assert parts('"a " + (b + c)') == [("lit", "a ", "none"), ("expr", "(b + c)", "none")]
    assert detect_string_form(expr('"a" "b" + c')) == "concat"
    assert detect_string_form(expr('"a" "b"')) == "implicit-concat"


def test_percent_forms():
    assert parts('"x %s %d %%" % (a, b)') == [("lit", "x ", "none"), ("expr", "a", "str"), ("lit", " ", "none"),
                                              ("expr", "b", "int"), ("lit", " %", "none")]
    assert parts('"x %s" % a') == [("lit", "x ", "none"), ("expr", "a", "str")]
    assert analyze_string_build(expr('"x %s" % "lit"')).parts[0].text == "x lit"
    for bad in ('"%r" % a', '"%5s" % a', '"%(k)s" % {"k": a}', '"%s %s" % (a,)', '"%s" % (*a,)', '"x%" % a'):
        with pytest.raises(StringFormError):
            analyze_string_build(expr(bad))


def test_format_forms():
    assert parts('"x {} {}".format(a, b)')[1][1:] == ("a", "str")
    assert parts('"x {1} {0}".format(a, b)')[1][1] == "b"          # unordered but only with pure arguments
    assert parts('"x {n}".format(n=a)')[1][1] == "a"
    assert parts('"{0} {0}".format(a)')[0][1] == "a"
    for bad, fragment in [
        ('"{} {}".format(f(), g())', None),                         # fine: used in order
        ('"{1} {0}".format(f(), g())', "out of order"),
        ('"{0} {0}".format(f())', "more than once"),
        ('"{}".format(a, b)', "unused"),
        ('"{0.x}".format(a)', "attribute"),
        ('"{:>3}".format(a)', "format spec"),
        ('"{!r}".format(a)', "!r"),
        ('"{}".format(*a)', "star"),
        ('"{}".format(**a)', "star"),
        ('"{} {1}".format(a, b)', "numbering"),
        ('"{2}".format(a)', "missing"),
        ('"{n}".format(m=a)', "missing"),
        ('"{".format(a)', "invalid"),
    ]:
        if fragment is None:
            analyze_string_build(expr(bad))
            continue
        with pytest.raises(StringFormError, match=fragment):
            analyze_string_build(expr(bad))


def test_shlex_quote_unwrapped_and_marked():
    build = analyze_string_build(expr('f"echo {shlex.quote(x)}"'))
    assert build.parts[1].pre_quoted and build.parts[1].conversion == "none"
    other = analyze_string_build(expr('f"echo {quote(x)}"'), qualify=lambda e: "shlex.quote")
    assert other.parts[1].pre_quoted
    assert not analyze_string_build(expr('f"echo {pipes_x(x)}"')).parts[1].pre_quoted


def test_not_a_build_and_forbidden_interpolations():
    for code in ("cmd", "f(x)", "a if b else c", "a + b", "x.y", "b'a' + x"):
        with pytest.raises(NotStringBuild):
            analyze_string_build(expr(code))
        assert detect_string_form(expr(code)) is None
    for code in ('f"{[1]}"', 'f"{a, b}"', 'f"{ {1: 2} }"', 'f"{x for x in y}"'):
        with pytest.raises(StringFormError):
            analyze_string_build(expr(code))
    for code in ('f"{x!r}"', 'f"{x:>4}"', 'f"{x=}"'):
        with pytest.raises(StringFormError):
            analyze_string_build(expr(code))


def test_skeleton_and_quote_style():
    build = analyze_string_build(expr("'cat ' + p + \" x\""))
    assert build.skeleton() == "cat {} x" and build.literal_text == "cat  x"
    assert build.quote == "'"
    assert analyze_string_build(expr('f"a {b}"')).quote == '"'
    assert [p.text for p in build.expressions] == [""]


def test_known_str():
    ps = parse_source("def f(str):\n    str(1)\nstr(2)\n")
    shadowed, builtin = [c for c, _ in ps.calls()]
    assert cstutil.is_known_str(expr('"a"')) and cstutil.is_known_str(expr('f"{x}"'))
    assert cstutil.is_known_str(expr("str(x)"))                      # no parsed context: assume builtin
    assert not cstutil.is_known_str(shadowed, ps)
    assert cstutil.is_known_str(builtin, ps)
    assert not cstutil.is_known_str(expr("x")) and not cstutil.is_known_str(expr("b'a'"))
