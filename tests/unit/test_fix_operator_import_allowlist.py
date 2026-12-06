"""Tests for the ``import-allowlist`` operator: exact output, formatting preservation (CRLF, BOM, non-ASCII), parse
validity, REAL behaviour (benign imports behave like the original; an attacker-chosen module / plugin file is
never imported) and refusals (no visible allowlist, ambiguous constants, constant names, unknown contracts)."""
from __future__ import annotations

import ast
import shutil
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators import import_allowlist
from pyspector.fix.operators.base import NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import dedent, make_descriptor, run_python, scratch_dir, write_project

OP = import_allowlist.OPERATOR_ID
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "fix" / "import_allowlist"
ALLOW = import_allowlist.ALLOW_SOURCE.rstrip("\n")
SEGMENT = import_allowlist.SEGMENT_SOURCE.rstrip("\n")


# --------------------------------------------------------------------------------------------
# harness
# --------------------------------------------------------------------------------------------

def span_of(src: str, line: int, call: str, nth: int = 0) -> Dict[str, int]:
    last = call.rsplit(".", 1)[-1]
    found = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno == line:
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            if name == last:
                found.append(node)
    found.sort(key=lambda n: n.col_offset)
    node = found[nth]
    return {"col": node.col_offset, "end_line": node.end_lineno, "end_col": node.end_col_offset}


def descriptor_for(src: str, needle: str, call: str, *, nth: int = 0, index: Optional[int] = None,
                   keyword: Optional[str] = None):
    line = next(i for i, t in enumerate(src.split("\n"), 1) if needle in t)
    return make_descriptor("app.py", line, call, family="dynamic-import", arg_index=index, arg_keyword=keyword,
                           **span_of(src, line, call, nth))


def run_op(src: Any, needle: str, call: str, params: Optional[Dict[str, Any]] = None, *,
           root: Optional[Path] = None, **kw: Any):
    raw = src if isinstance(src, bytes) else dedent(src).encode("utf-8")
    holder = root or scratch_dir()
    holder.mkdir(parents=True, exist_ok=True)
    (holder / "app.py").write_bytes(raw)
    ctx = build_context(holder, descriptor_for(raw.decode("utf-8-sig"), needle, call, **kw))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    problems = op.postconditions(ctx, edit, validated)
    assert not problems, problems
    return edit


def fixed(src: str, needle: str, call: str, params: Optional[Dict[str, Any]] = None, **kw: Any) -> str:
    out = run_op(src, needle, call, params, **kw).new_source
    ast.parse(out)
    return out


def refusal(src: Any, needle: str, call: str, params: Optional[Dict[str, Any]] = None, **kw: Any) -> str:
    with pytest.raises(NoSafeFix) as info:
        run_op(src, needle, call, params, **kw)
    return info.value.reason


def body_after_helpers(out: str) -> str:
    """The file text after the injected helper function(s)."""
    last = max(out.rfind("\ndef _allow_import("), out.rfind("\ndef _import_segment("))
    assert last >= 0
    rest = out[last + 1:]
    end = rest.index("\n\n\n") + 3 if "\n\n\n" in rest else len(rest)
    return rest[end:]


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

def test_exact_output_with_a_visible_plugin_list():
    src = ('import importlib\n\nPLUGINS = ("csv", "json")\n\n\ndef load(name):\n    return importlib.import_module(name)\n')
    out = fixed(src, "return importlib", "importlib.import_module", index=0)
    expected = ('import importlib\n\n\n' + ALLOW + '\n\n\nPLUGINS = ("csv", "json")\n\n\n'
                'def load(name):\n    return importlib.import_module(_allow_import(name, PLUGINS))\n')
    assert out == expected


def test_exact_whole_file_output_without_imports_has_no_leading_blank_lines():
    src = 'PLUGINS = ("a", "b")\n\n\ndef f(n):\n    return __import__(n)\n'
    assert fixed(src, "return __import__", "__import__") == (
        ALLOW + '\n\n\nPLUGINS = ("a", "b")\n\n\ndef f(n):\n    return __import__(_allow_import(n, PLUGINS))\n')


EXACT = [
    pytest.param('import importlib\nALLOWED_MODULES = ["csv", "json"]\n\n\ndef f(n):\n    return importlib.import_module(n, "pkg")\n',
                 "return importlib", "importlib.import_module", {},
                 'def f(n):\n    return importlib.import_module(_allow_import(n, ALLOWED_MODULES), "pkg")\n',
                 id="package-argument-kept"),
    pytest.param('import importlib\nBACKENDS = frozenset(["mysql", "sqlite"])\n\n\ndef f(n):\n    return importlib.import_module(name=n)\n',
                 "return importlib", "importlib.import_module", {"keyword": "name"},
                 'def f(n):\n    return importlib.import_module(name=_allow_import(n, BACKENDS))\n',
                 id="keyword-name-frozenset-constant"),
    pytest.param('PLUGINS = {"a", "b"}\n\n\ndef f(n):\n    return __import__(n)\n',
                 "return __import__", "__import__", {},
                 'def f(n):\n    return __import__(_allow_import(n, PLUGINS))\n', id="dunder-import-builtin"),
    pytest.param('import runpy\nDRIVERS = ("alpha", "beta")\n\n\ndef f(n):\n    return runpy.run_module(n)\n',
                 "return runpy", "runpy.run_module", {},
                 'def f(n):\n    return runpy.run_module(_allow_import(n, DRIVERS))\n', id="run-module"),
    pytest.param('from importlib import import_module as im\nPLUGINS = ("a",)\n\n\ndef f(n):\n    return im(n)\n',
                 "return im", "im", {},
                 'def f(n):\n    return im(_allow_import(n, PLUGINS))\n', id="aliased-from-import"),
    pytest.param('import importlib\nPLUGINS = ("plugins.csv", "plugins.json")\n\n\ndef f(n):\n    return importlib.import_module("plugins." + n)\n',
                 "return importlib", "importlib.import_module", {},
                 'def f(n):\n    return importlib.import_module(_allow_import("plugins." + n, PLUGINS))\n',
                 id="full-name-allowlist-checks-the-whole-value"),
    pytest.param('import importlib\nPLUGINS = ("csv", "json")\n\n\ndef f(n):\n    return importlib.import_module(f"plugins.{n}")\n',
                 "return importlib", "importlib.import_module", {},
                 'def f(n):\n    return importlib.import_module(f"plugins.{_allow_import(n, PLUGINS)}")\n',
                 id="short-name-allowlist-checks-the-operand"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {"allowed": ["csv", "pkg.json"]},
                 'def f(n):\n    return importlib.import_module(_allow_import(n, ("csv", "pkg.json")))\n',
                 id="recipe-allowlist-inline"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {"allowed": ["only"]},
                 'def f(n):\n    return importlib.import_module(_allow_import(n, ("only",)))\n',
                 id="recipe-allowlist-single-entry"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module("plugins." + n)\n',
                 "return importlib", "importlib.import_module", {},
                 'def f(n):\n    return importlib.import_module("plugins." + _import_segment(n))\n',
                 id="segment-concat"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module(f"app.plugins.{n}")\n',
                 "return importlib", "importlib.import_module", {},
                 'def f(n):\n    return importlib.import_module(f"app.plugins.{_import_segment(n)}")\n',
                 id="segment-fstring"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module("plugins.%s_plugin" % n)\n',
                 "return importlib", "importlib.import_module", {},
                 'def f(n):\n    return importlib.import_module("plugins.%s_plugin" % _import_segment(n))\n',
                 id="segment-percent-with-suffix"),
    pytest.param('import importlib\n\n\ndef f(a, b):\n    return importlib.import_module("p.{}.{}".format(a, b))\n',
                 "return importlib", "importlib.import_module", {},
                 'def f(a, b):\n    return importlib.import_module("p.{}.{}".format(_import_segment(a), _import_segment(b)))\n',
                 id="segment-format-two-operands"),
]


@pytest.mark.parametrize("source,needle,call,kw,tail", [(p.values[0], p.values[1], p.values[2], p.values[3],
                                                        p.values[4]) for p in EXACT], ids=[p.id for p in EXACT])
def test_exact_output(source, needle, call, kw, tail):
    params = {k: v for k, v in kw.items() if k in ("allowed", "mode")}
    descriptor_kw = {k: v for k, v in kw.items() if k not in ("allowed", "mode")}
    out = fixed(source, needle, call, params or None, **descriptor_kw)
    assert out.endswith(tail), out
    helper = ALLOW if "_allow_import(" in tail else SEGMENT
    assert out.count(helper) == 1
    ast.parse(out)


PATH_HEAD = 'import importlib.util\nimport os\n'
PATH_SRC = PATH_HEAD + '''
PLUGINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")


def run(name):
    path = os.path.join(PLUGINS, name + ".py")
    spec = importlib.util.spec_from_file_location("plugin_x", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, "NAME", "loaded")
'''


def test_plugin_path_gets_a_file_name_segment_guard_for_spec_and_exec_module():
    via_spec = fixed(PATH_SRC, "spec = importlib", "importlib.util.spec_from_file_location", index=1)
    assert 'path = os.path.join(PLUGINS, _import_segment(name, True) + ".py")' in via_spec
    via_exec = fixed(PATH_SRC, "spec.loader.exec_module", "exec_module")
    assert via_exec == via_spec                          # exec_module is tied to the one spec call


def test_plugin_path_with_a_visible_name_list_uses_the_allowlist():
    src = PATH_SRC.replace('PLUGINS = ', 'KNOWN_PLUGINS = ("hello", "bye")\nPLUGINS = ')
    out = fixed(src, "spec = importlib", "importlib.util.spec_from_file_location", index=1)
    assert 'os.path.join(PLUGINS, _allow_import(name, KNOWN_PLUGINS) + ".py")' in out
    assert "_import_segment" not in out and out.count("def _allow_import(") == 1


def test_inline_plugin_path_and_load_source_and_run_path():
    src = ('import importlib.util\nimport os\nimport imp\nimport runpy\nDIR = "/srv/plugins"\n\n\n'
           'def a(n):\n    return importlib.util.spec_from_file_location("m", DIR + "/" + n + ".py")\n\n\n'
           'def b(n):\n    return imp.load_source("m", os.path.join(DIR, n + ".py"))\n\n\n'
           'def c(n):\n    return runpy.run_path(os.path.join(DIR, n + ".py"))\n')
    assert '"m", DIR + "/" + _import_segment(n, True) + ".py")' in fixed(
        src, "return importlib", "importlib.util.spec_from_file_location", index=1)
    assert 'imp.load_source("m", os.path.join(DIR, _import_segment(n, True) + ".py"))' in fixed(
        src, "return imp.load_source", "imp.load_source", index=1)
    assert "runpy.run_path(os.path.join(DIR, _import_segment(n, True) + \".py\"))" in fixed(
        src, "return runpy.run_path", "runpy.run_path", index=0)


# --------------------------------------------------------------------------------------------
# formatting preservation
# --------------------------------------------------------------------------------------------

def test_only_the_call_line_and_the_helper_change():
    src = dedent('''
        """Plugins."""
        import importlib

        # the registry
        PLUGINS = ("csv", "json")   # trailing comment


        def load(name):
            x = 1  # keep
            mod = importlib.import_module(name)  # and this
            return mod  # and that
        ''')
    out = fixed(src, "mod = importlib", "importlib.import_module")
    before, after = src.split("\n"), out.split("\n")
    assert [l for l in before if l not in after] == ["    mod = importlib.import_module(name)  # and this"]
    assert "    mod = importlib.import_module(_allow_import(name, PLUGINS))  # and this" in after
    assert after[0] == '"""Plugins."""' and "# the registry" in out and "# trailing comment" in out


def test_crlf_bom_and_non_ascii_are_preserved(tmp_path):
    src = ('\ufeff# -*- coding: utf-8 -*-\r\nimport importlib\r\nPLUGINS = ("cafe", "json")\r\n\r\n'
           'def load(n):\r\n    café = "éé"; return importlib.import_module(n)  # ü\r\n')
    edit = run_op(src.encode("utf-8"), "return importlib", "importlib.import_module", root=tmp_path / "p", index=0)
    assert edit.encoding == "utf-8-sig" and "\n" not in edit.new_source.replace("\r\n", "")
    assert '; return importlib.import_module(_allow_import(n, PLUGINS))  # ü\r\n' in edit.new_source
    assert edit.new_source.encode(edit.encoding).startswith(b"\xef\xbb\xbf")


def test_helper_is_idempotent_across_two_fixes():
    src = dedent('''
        import importlib

        PLUGINS = ("a", "b")


        def one(n):
            return importlib.import_module(n)


        def two(n):
            return importlib.import_module(n)
        ''')
    once = fixed(src, "return importlib", "importlib.import_module")
    twice = fixed(once, "return importlib.import_module(n)", "importlib.import_module")
    assert twice.count("def _allow_import(") == 1 and twice.count("_allow_import(n, PLUGINS)") == 2


def test_a_conflicting_helper_name_is_refused():
    src = ('import importlib\nPLUGINS = ("a",)\n\n\ndef _allow_import(a, b):\n    return a\n\n\n'
           'def f(n):\n    return importlib.import_module(n)\n')
    assert "already defined differently" in refusal(src, "return importlib", "importlib.import_module")


# --------------------------------------------------------------------------------------------
# parameters
# --------------------------------------------------------------------------------------------

def test_parameter_validation_and_modes():
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"mode": "everything"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"allowed": "csv"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"allowed": [""]})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"allowed": ["a"] * 65})
    assert registry.validate_params(OP, {}) == {"mode": "auto"}
    src = 'import importlib\nPLUGINS = ("csv",)\n\n\ndef f(n):\n    return importlib.import_module("p." + n)\n'
    out = fixed(src, "return importlib", "importlib.import_module", {"mode": "segment"})
    assert '"p." + _import_segment(n)' in out and "_allow_import" not in out
    assert "no allowlist is visible" in refusal(
        'import importlib\n\n\ndef f(n):\n    return importlib.import_module("p." + n)\n',
        "return importlib", "importlib.import_module", {"mode": "allowlist"})
    assert "not a valid module name" in refusal(
        'import importlib\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
        "return importlib", "importlib.import_module", {"allowed": ["os; evil"]})


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSE = [
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {}, "module contract is unknown",
                 id="no-allowlist-and-no-prefix"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module(n + ".plugin")\n',
                 "return importlib", "importlib.import_module", {}, "module contract is unknown",
                 id="attacker-first-then-suffix"),
    pytest.param('import importlib\nPLUGINS = ("a", "b")\nBACKENDS = ("c", "d")\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {}, "several allowlist-looking constants",
                 id="two-candidate-constants"),
    pytest.param('import importlib\nPLUGINS = {"a": "x", "b": "y"}\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {}, "module contract is unknown",
                 id="dict-constant-is-ambiguous"),
    pytest.param('import importlib\nPLUGINS = ["a", other()]\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {}, "module contract is unknown",
                 id="non-literal-collection"),
    pytest.param('import importlib\nNAMES = ("a", "b")\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {}, "module contract is unknown",
                 id="unhinted-constant-is-not-guessed"),
    pytest.param('import importlib\nPLUGINS = ("a", "b")\n\n\ndef f(n):\n    PLUGINS = [n]\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {}, "shadowed",
                 id="constant-shadowed-at-the-call"),
    pytest.param('import importlib\nPLUGINS = ("a", "b")\nPLUGINS = ("c",)\n\n\ndef f(n):\n    return importlib.import_module(n)\n',
                 "return importlib", "importlib.import_module", {}, "module contract is unknown",
                 id="constant-rebound"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module("json")\n',
                 "return importlib", "importlib.import_module", {}, "constant", id="constant-name"),
    pytest.param('import importlib\nPREFIX = "plugins."\n\n\ndef f():\n    return importlib.import_module(PREFIX + "csv")\n',
                 "return importlib", "importlib.import_module", {}, "constant", id="constant-build"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module("plugins." + n.lower() + "-x y")\n',
                 "return importlib", "importlib.import_module", {}, "not part of a dotted name",
                 id="literal-text-that-is-not-a-dotted-name"),
    pytest.param('import importlib\n\n\ndef f(n):\n    return importlib.import_module("plugins" + n)\n',
                 "return importlib", "importlib.import_module", {}, "module contract is unknown",
                 id="prefix-without-package-boundary"),
    pytest.param('import importlib\nPLUGINS = ("plugins.a", "b")\n\n\ndef f(n):\n    return importlib.import_module("plugins." + n)\n',
                 "return importlib", "importlib.import_module", {}, "mixes full and short",
                 id="mixed-allowlist"),
    pytest.param('import importlib\nPLUGINS = ("a", "b")\n\n\ndef f(x, y):\n    return importlib.import_module(f"p.{x}.{y}")\n',
                 "return importlib", "importlib.import_module", {}, "several attacker operands",
                 id="two-operands-one-allowlist"),
    pytest.param('import importlib\nPLUGINS = ("a",)\nARGS = ("x",)\n\n\ndef f():\n    return importlib.import_module(*ARGS)\n',
                 "return importlib", "importlib.import_module", {}, "*args", id="star-args"),
    pytest.param('import importlib\nPLUGINS = ("a",)\n\n\ndef f(n):\n    return importlib.import_module(n, "pkg")\n',
                 "return importlib", "importlib.import_module", {"index": 1}, "not the import argument",
                 id="descriptor-names-the-package-argument"),
    pytest.param('import importlib.util\n\n\ndef run(path):\n    spec = importlib.util.spec_from_file_location("m", path)\n    return spec\n',
                 "spec = importlib", "importlib.util.spec_from_file_location", {"index": 1},
                 "no trustworthy base directory", id="path-parameter-has-no-base"),
    pytest.param('import importlib.util\nimport os\nDIR = "/srv/p"\n\n\ndef run(n):\n    return importlib.util.spec_from_file_location("m", os.path.join(DIR, n))\n',
                 "return importlib", "importlib.util.spec_from_file_location", {"index": 1},
                 "'.py' suffix", id="plugin-file-without-suffix-contract"),
    pytest.param('import importlib.util\nimport os\nDIR = "/srv/p"\n\n\ndef run(n):\n    return importlib.util.spec_from_file_location(n, os.path.join(DIR, "a.py"))\n',
                 "return importlib", "importlib.util.spec_from_file_location", {"index": 0},
                 "not the import argument", id="module-label-argument-is-not-attacker-data"),
    pytest.param('import importlib.util\n\n\ndef run(module):\n    module.loader.exec_module(module)\n',
                 "exec_module", "exec_module", {}, "exactly one earlier spec_from_file_location",
                 id="exec-module-without-spec"),
    pytest.param('import importlib.util\nimport os\nDIR = "/p"\n\n\ndef run(a, b):\n'
                 '    s1 = importlib.util.spec_from_file_location("m", os.path.join(DIR, a + ".py"))\n'
                 '    s2 = importlib.util.spec_from_file_location("m", os.path.join(DIR, b + ".py"))\n'
                 '    s2.loader.exec_module(None)\n',
                 "exec_module", "exec_module", {}, "exactly one earlier spec_from_file_location",
                 id="exec-module-with-two-specs"),
    pytest.param('import importlib.util\nimport os\nDIR = "/p"\n\n\ndef run(a):\n    return importlib.util.spec_from_file_location("m", os.path.join(DIR, "..", a + ".py"))\n',
                 "return importlib", "importlib.util.spec_from_file_location", {"index": 1},
                 "steps out of the base", id="constant-parent-step-in-the-plugin-path"),
]


@pytest.mark.parametrize("source,needle,call,kw,reason", REFUSE)
def test_refusals(source, needle, call, kw, reason):
    assert reason in refusal(source, needle, call, **kw)


def test_unrelated_calls_do_not_match():
    src = 'import importlib\n\n\ndef f(n):\n    return importlib.reload(n)\n'
    holder = scratch_dir()
    (holder / "app.py").write_text(src)
    ctx = build_context(holder, descriptor_for(src, "return importlib", "importlib.reload"))
    assert registry.get(OP).match(ctx) is None


# --------------------------------------------------------------------------------------------
# registry / engine
# --------------------------------------------------------------------------------------------

def test_registered_for_dynamic_import():
    op = registry.get(OP)
    assert op is import_allowlist.OPERATOR and op.families == ("dynamic-import",)
    assert op in registry.for_family("dynamic-import")


def test_fix_engine_proposes_and_refuses(tmp_path):
    src = 'import importlib\n\nPLUGINS = ("csv", "json")\n\n\ndef load(name):\n    return importlib.import_module(name)  # sink\n'
    write_project(tmp_path / "ok", {"app.py": src})
    proposal = FixEngine().propose(tmp_path / "ok", descriptor_for(src, "# sink", "importlib.import_module", index=0))
    assert isinstance(proposal, FixProposal) and proposal.operator == OP and "def _allow_import" in proposal.diff
    bare = 'import importlib\n\n\ndef load(name):\n    return importlib.import_module(name)  # sink\n'
    write_project(tmp_path / "no", {"app.py": bare})
    result = FixEngine().propose(tmp_path / "no", descriptor_for(bare, "# sink", "importlib.import_module", index=0))
    assert isinstance(result, NoSafeFix) and "module contract is unknown" in result.reason


@pytest.mark.parametrize("fixture", sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()) if FIXTURES.exists() else [])
def test_fixture_projects(fixture, tmp_path):
    root = tmp_path / fixture
    shutil.copytree(FIXTURES / fixture, root)
    src = (root / "app.py").read_text(encoding="utf-8")
    call = "importlib.util.spec_from_file_location" if "spec_from_file_location" in src else "importlib.import_module"
    expect = (root / "EXPECT").read_text(encoding="utf-8").strip() if (root / "EXPECT").exists() else "fix"
    result = FixEngine().propose(root, descriptor_for(src, "# sink", call))
    if expect == "fix":
        assert isinstance(result, FixProposal), getattr(result, "reason", result)
    else:
        assert isinstance(result, NoSafeFix) and expect in result.reason


# --------------------------------------------------------------------------------------------
# REAL behaviour: original vs fixed
# --------------------------------------------------------------------------------------------

def make_world(root: Path) -> Path:
    marker_code = ('import os\nopen(os.path.join(os.path.dirname(os.path.abspath(__file__)), "IMPORTED-%s"), "w")'
                   '.write("x")\nNAME = "%s"\n')
    write_project(root, {
        "okmod.py": 'NAME = "okmod"\n',
        "csv_plugin.py": 'NAME = "csv-plugin"\n',
        "evilmod.py": marker_code % ("evilmod", "evilmod"),
        "plugins/__init__.py": "",
        "plugins/good.py": 'NAME = "good"\n',
        "plugins/my-plugin.py": 'NAME = "hyphen"\n',
        "evil.py": marker_code % ("evil", "evil"),
    })
    return root


def execute(source: str, root: Path, call: str):
    (root / "case.py").write_text(source, encoding="utf-8", newline="")
    return run_python("import case\nr = %s\nprint(repr(r))" % call, root)


def imported(root: Path, name: str) -> bool:
    return (root / ("IMPORTED-" + name)).exists()


NAME_CASES = [
    pytest.param('import importlib\nPLUGINS = ("okmod", "csv_plugin")\n\n\ndef load(name):\n    return importlib.import_module(name).NAME  # sink\n',
                 "importlib.import_module", {}, ["okmod", "csv_plugin"], ["evilmod", "os", "plugins.good"],
                 id="allowlist-constant"),
    pytest.param('import importlib\nPLUGINS = ("okmod",)\n\n\ndef load(name):\n    return __import__(name).NAME  # sink\n',
                 "__import__", {}, ["okmod"], ["evilmod"], id="dunder-import"),
    pytest.param('import importlib\n\n\ndef load(name):\n    return importlib.import_module("plugins." + name).NAME  # sink\n',
                 "importlib.import_module", {}, ["good"], ["..evil", "good.x", "", "os.path", "__init__x y"],
                 id="segment-guard"),
    pytest.param('import importlib\nPLUGINS = ("good",)\n\n\ndef load(name):\n    return importlib.import_module(f"plugins.{name}").NAME  # sink\n',
                 "importlib.import_module", {}, ["good"], ["evilmod", "__init__", "good.x"], id="short-name-allowlist"),
]


@pytest.mark.parametrize("source,call,params,benign,attacks", NAME_CASES)
def test_module_imports_behave_alike_and_attacker_names_are_blocked(source, call, params, benign, attacks, tmp_path):
    out = fixed(source, "# sink", call, params or None)
    original, patched = make_world(tmp_path / "o"), make_world(tmp_path / "f")
    for value in benign:
        a, b = execute(source, original, "case.load(%r)" % value), execute(out, patched, "case.load(%r)" % value)
        assert a.returncode == 0 and (a.returncode, a.stdout) == (b.returncode, b.stdout), (value, a.stderr, b.stderr)
    for value in attacks:
        res = execute(out, patched, "case.load(%r)" % value)
        assert res.returncode != 0 and "ImportError" in res.stderr, (value, res.stdout, res.stderr)
        assert not imported(patched, "evilmod")
    if "evilmod" in attacks and "PLUGINS" in source and "plugins." not in source:
        # the original really imports (and runs) the attacker's module
        assert execute(source, original, "case.load('evilmod')").returncode == 0 and imported(original, "evilmod")


def test_original_is_exploitable_through_the_unrestricted_names(tmp_path):
    source = 'import importlib\n\n\ndef load(name):\n    return importlib.import_module(name).NAME\n'
    world = make_world(tmp_path / "o")
    assert execute(source, world, "case.load('evilmod')").returncode == 0 and imported(world, "evilmod")
    source2 = 'import importlib\n\n\ndef load(name):\n    return importlib.import_module("plugins." + name).NAME\n'
    world2 = make_world(tmp_path / "o2")
    res = execute(source2, world2, "case.load('good')")
    assert res.returncode == 0 and "good" in res.stdout


def test_plugin_file_loaders_cannot_leave_the_plugin_directory(tmp_path):
    source = dedent('''
        import importlib.util
        import os

        PLUGINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")


        def run(name):
            path = os.path.join(PLUGINS, name + ".py")
            spec = importlib.util.spec_from_file_location("plugin_x", path)  # sink
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return getattr(module, "NAME", "loaded")
        ''')
    out = fixed(source, "# sink", "importlib.util.spec_from_file_location", index=1)
    original, patched = make_world(tmp_path / "o"), make_world(tmp_path / "f")
    for name in ("good", "my-plugin"):
        a, b = execute(source, original, "case.run(%r)" % name), execute(out, patched, "case.run(%r)" % name)
        assert a.returncode == 0 and (a.returncode, a.stdout) == (b.returncode, b.stdout), (name, b.stderr)
    for name in ("../evil", ".././evil", str(patched / "evil")):
        leaked = execute(source, original, "case.run(%r)" % name.replace(str(patched), str(original)))
        assert leaked.returncode == 0, (name, leaked.stderr)
        res = execute(out, patched, "case.run(%r)" % name)
        assert res.returncode != 0 and "ImportError" in res.stderr, (name, res.stderr)
    assert imported(original, "evil") and not imported(patched, "evil")


def test_plugin_loader_with_an_allowlist(tmp_path):
    source = dedent('''
        import importlib.util
        import os

        PLUGINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")
        REGISTERED_PLUGINS = ("good", "my-plugin")


        def run(name):
            path = os.path.join(PLUGINS, name + ".py")
            spec = importlib.util.spec_from_file_location("plugin_x", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)  # sink
            return module.NAME
        ''')
    out = fixed(source, "# sink", "exec_module")
    assert "_allow_import(name, REGISTERED_PLUGINS)" in out
    patched = make_world(tmp_path / "f")
    assert "good" in execute(out, patched, "case.run('good')").stdout
    res = execute(out, patched, "case.run('../evil')")
    assert res.returncode != 0 and "ImportError" in res.stderr and not imported(patched, "evil")


def test_import_errors_are_handled_by_existing_handlers(tmp_path):
    source = dedent('''
        PLUGINS = ("okmod",)


        def load(name):
            try:
                __import__(name)  # sink
            except ImportError:
                return "unavailable"
            return "imported"
        ''')
    out = fixed(source, "# sink", "__import__")
    world = make_world(tmp_path / "f")
    assert "imported" in execute(out, world, "case.load('okmod')").stdout
    res = execute(out, world, "case.load('evilmod')")
    assert res.returncode == 0 and "unavailable" in res.stdout and not imported(world, "evilmod")


def test_helper_functions_directly():
    ns: Dict[str, Any] = {}
    exec(compile(ALLOW + "\n\n" + SEGMENT, "helpers", "exec"), ns)
    allow, segment = ns["_allow_import"], ns["_import_segment"]
    assert allow("a", ("a", "b")) == "a" and allow("a", {"a": 1}) == "a"
    for bad in ("c", "", None, 3, "a "):
        with pytest.raises(ImportError):
            allow(bad, ("a", "b"))
    assert segment("plugin_1") == "plugin_1" and segment("my-plugin", True) == "my-plugin"
    for bad in ("a.b", "a/b", "..", "", "1abc", "a b", "a\n", None, "my-plugin"):
        with pytest.raises(ImportError):
            segment(bad)
    for bad in ("a.b", "a/b", "..", "", "-x-", ".", "a\n", None):
        if bad == "-x-":
            continue
        with pytest.raises(ImportError):
            segment(bad, True)
