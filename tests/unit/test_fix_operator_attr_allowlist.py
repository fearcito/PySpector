"""Tests for the ``dynamic-attribute-allowlist`` operator: exact output, formatting preservation (CRLF, BOM,
non-ASCII), parse validity, REAL behaviour (benign names behave like the original; unlisted, private, dunder and
privilege-looking names neither read, write, delete nor probe anything) and refusals (no visible allowlist,
inherited attributes, ambiguous constants...)."""
from __future__ import annotations

import ast
import shutil
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators import attr_allowlist
from pyspector.fix.operators.base import NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import dedent, make_descriptor, run_python, scratch_dir, write_project

OP = attr_allowlist.OPERATOR_ID
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "fix" / "attr_allowlist"
POLICY = attr_allowlist.POLICY_SOURCE.rstrip("\n")


# --------------------------------------------------------------------------------------------
# harness
# --------------------------------------------------------------------------------------------

def span_of(src: str, line: int, call: str, nth: int = 0) -> Dict[str, int]:
    found = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno == line and getattr(node.func, "id", "") == call:
            found.append(node)
    found.sort(key=lambda n: n.col_offset)
    node = found[nth]
    return {"col": node.col_offset, "end_line": node.end_lineno, "end_col": node.end_col_offset}


def descriptor_for(src: str, needle: str, call: str, *, nth: int = 0, index: Optional[int] = 1,
                   keyword: Optional[str] = None, receiver: bool = False):
    line = next(i for i, t in enumerate(src.split("\n"), 1) if needle in t)
    desc = make_descriptor("app.py", line, call, family="dynamic-attribute", arg_index=index, arg_keyword=keyword,
                           **span_of(src, line, call, nth))
    desc.sink.argument.receiver = receiver
    return desc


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


PROFILE = '''
class Profile:
    def __init__(self):
        self.nickname = "guest"
        self.bio = ""
        self.is_admin = False


profile = Profile()


def update(field, value):
    setattr(profile, field, value)  # sink
    return dict(vars(profile))
'''


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

def test_exact_output_class_derived_allowlist_drops_sensitive_names():
    out = fixed(PROFILE, "# sink", "setattr")
    helper_block = attr_allowlist.HELPER_SOURCES["setattr"].rstrip("\n")
    assert out.count(helper_block) == 1 and out.count(POLICY) == 1
    assert '    _safe_setattr(("nickname", "bio"), profile, field, value)  # sink\n' in out
    assert "is_admin" in out and '"is_admin"' not in out          # the attribute stays, it just is not selectable
    assert out.index("def _attr_name_allowed") < out.index("class Profile")


def test_exact_whole_file_output_without_and_with_leading_imports():
    src = 'ALLOWED = ("a", "b")\n\n\ndef f(o, k):\n    return getattr(o, k)\n'
    getter = attr_allowlist.HELPER_SOURCES["getattr"].rstrip("\n")
    body = POLICY + "\n\n\n" + getter + "\n\n\n" + 'ALLOWED = ("a", "b")\n\n\ndef f(o, k):\n    return _safe_getattr(ALLOWED, o, k)\n'
    assert fixed(src, "return getattr", "getattr") == body            # no blank lines before the first statement
    assert fixed("import os\n" + src, "return getattr", "getattr") == "import os\n\n\n" + body


EXACT = [
    pytest.param('ALLOWED_FIELDS = ("title", "author")\n\n\ndef f(o, k):\n    return getattr(o, k, "n/a")\n',
                 "return getattr", "getattr", {}, '    return _safe_getattr(ALLOWED_FIELDS, o, k, "n/a")\n',
                 "getattr", id="getattr-default-constant"),
    pytest.param('EDITABLE = frozenset(["a", "b"])\n\n\ndef f(o, k):\n    return getattr(o, k)\n',
                 "return getattr", "getattr", {}, '    return _safe_getattr(EDITABLE, o, k)\n', "getattr",
                 id="getattr-frozenset-constant"),
    pytest.param('PUBLIC_ATTRS = ["a", "b"]\n\n\ndef f(o, k):\n    return hasattr(o, k)\n',
                 "return hasattr", "hasattr", {}, '    return _safe_hasattr(PUBLIC_ATTRS, o, k)\n', "hasattr",
                 id="hasattr"),
    pytest.param('WRITABLE = {"a", "b"}\n\n\ndef f(o, k, v):\n    setattr(o, k, v)\n',
                 "setattr(", "setattr", {}, '    _safe_setattr(WRITABLE, o, k, v)\n', "setattr", id="setattr-set-constant"),
    pytest.param('ALLOWED = ("a",)\n\n\ndef f(o, k):\n    delattr(o, k)\n',
                 "delattr(", "delattr", {}, '    _safe_delattr(ALLOWED, o, k)\n', "delattr", id="delattr"),
    pytest.param('def f(o, k):\n    return getattr(o, k, None)\n',
                 "return getattr", "getattr", {"allowed": ["a", "b_c"]}, '    return _safe_getattr(("a", "b_c"), o, k, None)\n',
                 "getattr", id="recipe-allowlist-inline"),
    pytest.param('def f(o, k):\n    return getattr(o, k)\n',
                 "return getattr", "getattr", {"allowed": ["only"]}, '    return _safe_getattr(("only",), o, k)\n',
                 "getattr", id="recipe-allowlist-single-entry"),
    pytest.param('def f(o, k):\n    return getattr(o, k)\n',
                 "return getattr", "getattr", {"policy": "public-names"}, '    return _safe_getattr(None, o, k)\n',
                 "getattr", id="public-names-policy"),
    pytest.param('def f(o, k, v):\n    if hasattr(o, k):\n        setattr(o, k, v)\n',
                 "if hasattr", "hasattr", {"policy": "public-names"}, '    if _safe_hasattr(None, o, k):\n        setattr(o, k, v)\n',
                 "hasattr", id="only-the-located-call-changes"),
    pytest.param('class C:\n    x = 1\n    y: int = 2\n    z: int\n    def __init__(self):\n        self.w = 3\n'
                 '        self._hidden = 4\n    @property\n    def p(self):\n        return 5\n    def method(self):\n        pass\n\n\n'
                 'c = C()\n\n\ndef f(k):\n    return getattr(c, k)\n',
                 "return getattr", "getattr", {}, '    return _safe_getattr(("x", "y", "z", "w", "p"), c, k)\n',
                 "getattr", id="class-attributes-annotations-self-and-properties"),
    pytest.param('class C:\n    __slots__ = ("a", "b")\n\n\ndef f(k):\n    c = C()\n    return getattr(c, k)\n',
                 "return getattr", "getattr", {}, '    return _safe_getattr(("a", "b"), c, k)\n', "getattr",
                 id="slots-and-local-instance"),
    pytest.param('class C:\n    def __init__(self):\n        self.is_admin = 1\n        self.name = 2\n\n\nc = C()\n\n\ndef f(k):\n    return getattr(c, k)\n',
                 "return getattr", "getattr", {"exclude_sensitive": False},
                 '    return _safe_getattr(("is_admin", "name"), c, k)\n', "getattr", id="sensitive-names-kept-on-request"),
]


@pytest.mark.parametrize("source,needle,call,params,line,sink", [(p.values[0], p.values[1], p.values[2], p.values[3],
                                                                  p.values[4], p.values[5]) for p in EXACT],
                         ids=[p.id for p in EXACT])
def test_exact_output(source, needle, call, params, line, sink):
    out = fixed(source, needle, call, params or None)
    assert line in out, out
    helper = attr_allowlist.HELPER_SOURCES[sink].rstrip("\n")
    assert out.count(helper) == 1 and out.count(POLICY) == 1
    ast.parse(out)


# --------------------------------------------------------------------------------------------
# formatting preservation
# --------------------------------------------------------------------------------------------

def test_only_the_call_line_and_the_helpers_change():
    src = dedent('''
        """Settings."""
        # the policy
        ALLOWED_FIELDS = ("title", "author")   # trailing


        def read(cfg, key):
            x = 1  # keep
            value = getattr(cfg, key, "n/a")  # and this
            return value  # and that
        ''')
    out = fixed(src, "value = getattr", "getattr")
    before, after = src.split("\n"), out.split("\n")
    assert [l for l in before if l not in after] == ['    value = getattr(cfg, key, "n/a")  # and this']
    assert '    value = _safe_getattr(ALLOWED_FIELDS, cfg, key, "n/a")  # and this' in after
    assert after[0] == '"""Settings."""' and "# the policy" in out and "# trailing" in out


def test_crlf_bom_and_non_ascii_are_preserved(tmp_path):
    src = ('\ufeff# -*- coding: utf-8 -*-\r\nALLOWED = ("a", "b")\r\n\r\ndef f(o, k):\r\n'
           '    caf\u00e9 = "\u00e9\u00e9"; return getattr(o, k)  # \u00fc\r\n')
    edit = run_op(src.encode("utf-8"), "return getattr", "getattr", root=tmp_path / "p")
    assert edit.encoding == "utf-8-sig" and "\n" not in edit.new_source.replace("\r\n", "")
    assert '; return _safe_getattr(ALLOWED, o, k)  # \u00fc\r\n' in edit.new_source
    assert edit.new_source.encode(edit.encoding).startswith(b"\xef\xbb\xbf")


def test_helpers_are_idempotent_across_fixes_and_two_kinds():
    src = dedent('''
        ALLOWED = ("a", "b")


        def one(o, k):
            return getattr(o, k)


        def two(o, k):
            return getattr(o, k, None)


        def three(o, k, v):
            setattr(o, k, v)
        ''')
    once = fixed(src, "return getattr(o, k)", "getattr")
    twice = fixed(once, "return getattr(o, k, None)", "getattr")
    thrice = fixed(twice, "setattr(o, k, v)", "setattr")
    assert thrice.count("def _attr_name_allowed(") == 1 and thrice.count("def _safe_getattr(") == 1
    assert thrice.count("def _safe_setattr(") == 1 and "_safe_getattr(ALLOWED, o, k, None)" in thrice


def test_a_conflicting_helper_is_refused():
    src = 'ALLOWED = ("a",)\n\n\ndef _attr_name_allowed(n, a):\n    return True\n\n\ndef f(o, k):\n    return getattr(o, k)\n'
    assert "already defined differently" in refusal(src, "return getattr", "getattr")


# --------------------------------------------------------------------------------------------
# parameters
# --------------------------------------------------------------------------------------------

def test_parameter_validation():
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"policy": "yolo"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"allowed": "a"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"allowed": ["a"] * 129})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"exclude_sensitive": "no"})
    assert registry.validate_params(OP, {}) == {"policy": "auto", "exclude_sensitive": True}
    assert "not a valid attribute name" in refusal('def f(o, k):\n    return getattr(o, k)\n', "return getattr",
                                                   "getattr", {"allowed": ["a b"]})
    assert "not a valid attribute name" in refusal('def f(o, k):\n    return getattr(o, k)\n', "return getattr",
                                                   "getattr", {"allowed": ["__class__"]})


def test_recipe_allowlist_wins_over_inference():
    out = fixed(PROFILE, "# sink", "setattr", {"allowed": ["bio"]})
    assert '_safe_setattr(("bio",), profile, field, value)' in out


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSE = [
    pytest.param('from types import SimpleNamespace\nfrom flask import request\n\n\ndef f():\n'
                 '    ns = SimpleNamespace(**dict(request.args))\n    return getattr(ns, request.args["f"], "n/a")\n',
                 "return getattr", "getattr", {}, "not a class defined once", id="namespace-from-request"),
    pytest.param('def f(obj, name):\n    return getattr(obj, name)\n', "return getattr", "getattr", {},
                 "not bound once to a call", id="parameter-object"),
    pytest.param('def f(request, name):\n    return getattr(request.user, name)\n', "return getattr", "getattr", {},
                 "not a plain variable", id="attribute-object"),
    pytest.param('class Base:\n    x = 1\n\n\nclass C(Base):\n    y = 2\n\n\nc = C()\n\n\ndef f(k):\n    return getattr(c, k)\n',
                 "return getattr", "getattr", {}, "inherited attributes are unknown", id="class-with-bases"),
    pytest.param('class C(metaclass=type):\n    y = 2\n\n\nc = C()\n\n\ndef f(k):\n    return getattr(c, k)\n',
                 "return getattr", "getattr", {}, "inherited attributes are unknown", id="class-with-keywords"),
    pytest.param('class C:\n    pass\n\n\nc = C()\nc = C()\n\n\ndef f(k):\n    return getattr(c, k)\n',
                 "return getattr", "getattr", {}, "not bound once", id="object-rebound"),
    pytest.param('class C:\n    def __init__(self):\n        self.is_admin = 1\n        self.password = 2\n\n\nc = C()\n\n\ndef f(k):\n    return getattr(c, k)\n',
                 "return getattr", "getattr", {}, "no non-sensitive public data attribute", id="only-sensitive-attributes"),
    pytest.param('def make():\n    class C:\n        x = 1\n    return C\n\n\nC = make()\nc = C()\n\n\ndef f(k):\n    return getattr(c, k)\n',
                 "return getattr", "getattr", {}, "not a class defined once", id="class-built-by-a-function"),
    pytest.param('ALLOWED_FIELDS = ("a",)\nPUBLIC_ATTRS = ("b",)\n\n\ndef f(o, k):\n    return getattr(o, k)\n',
                 "return getattr", "getattr", {}, "several allowlist-looking constants", id="two-constants"),
    pytest.param('ALLOWED_FIELDS = {"a": "x"}\n\n\ndef f(o, k):\n    return getattr(o, k)\n',
                 "return getattr", "getattr", {}, "not bound once to a call", id="dict-constant-is-ambiguous"),
    pytest.param('ALLOWED_FIELDS = ("a", 1)\n\n\ndef f(o, k):\n    return getattr(o, k)\n',
                 "return getattr", "getattr", {}, "not bound once to a call", id="non-string-collection"),
    pytest.param('FIELDS = ("a b",)\n\n\ndef f(o, k):\n    return getattr(o, k)\n',
                 "return getattr", "getattr", {}, "not bound once to a call", id="non-identifier-entries"),
    pytest.param('def f(o):\n    return getattr(o, "title")\n', "return getattr", "getattr", {}, "constant",
                 id="constant-name"),
    pytest.param('NAME = "title"\n\n\ndef f(o):\n    return getattr(o, NAME)\n', "return getattr", "getattr", {},
                 "constant", id="constant-name-variable"),
    pytest.param('def f(o, k):\n    return getattr(o, k)\n', "return getattr", "getattr", {"index": 0},
                 "not the attribute name", id="descriptor-names-the-object"),
    pytest.param('def f(o, k):\n    return getattr(o, k)\n', "return getattr", "getattr", {"receiver": True},
                 "not the attribute name", id="descriptor-says-receiver"),
    pytest.param('ARGS = (1, 2)\n\n\ndef f():\n    return getattr(*ARGS)\n', "return getattr", "getattr", {},
                 "*args", id="star-args"),
    pytest.param('def f(o, k):\n    return getattr(o, k)\n', "return getattr", "getattr", {"policy": "allowlist"},
                 "no attribute allowlist can be established", id="allowlist-policy-without-allowlist"),
    pytest.param('ALLOWED = ("a",)\n\n\ndef f(o, k):\n    ALLOWED = [k]\n    return getattr(o, k)\n',
                 "return getattr", "getattr", {}, "shadowed", id="constant-shadowed-at-the-call"),
]


@pytest.mark.parametrize("source,needle,call,kw,reason", REFUSE)
def test_refusals(source, needle, call, kw, reason):
    params = {k: v for k, v in kw.items() if k in ("policy", "allowed", "exclude_sensitive")}
    desc = {k: v for k, v in kw.items() if k not in params}
    assert reason in refusal(source, needle, call, params or None, **desc)


def test_shadowed_builtin_and_unrelated_calls_do_not_match():
    shadow = 'def getattr(o, k):\n    return 1\n\n\ndef f(o, k):\n    return getattr(o, k)\n'
    holder = scratch_dir()
    (holder / "app.py").write_text(shadow)
    ctx = build_context(holder, descriptor_for(shadow, "return getattr", "getattr"))
    assert registry.get(OP).match(ctx) is None
    other = 'def f(o, k):\n    return vars(o)\n'
    (holder / "app.py").write_text(other)
    ctx = build_context(holder, descriptor_for(other, "return vars", "vars"))
    assert registry.get(OP).match(ctx) is None


# --------------------------------------------------------------------------------------------
# registry / engine
# --------------------------------------------------------------------------------------------

def test_registered_for_dynamic_attribute():
    op = registry.get(OP)
    assert op is attr_allowlist.OPERATOR and op.families == ("dynamic-attribute",)
    assert op in registry.for_family("dynamic-attribute")


def test_fix_engine_proposes_and_refuses(tmp_path):
    src = dedent(PROFILE)
    write_project(tmp_path / "ok", {"app.py": src})
    proposal = FixEngine().propose(tmp_path / "ok", descriptor_for(src, "# sink", "setattr"))
    assert isinstance(proposal, FixProposal) and proposal.operator == OP and "_safe_setattr(" in proposal.diff
    bare = 'def f(o, k, v):\n    setattr(o, k, v)  # sink\n'
    write_project(tmp_path / "no", {"app.py": bare})
    result = FixEngine().propose(tmp_path / "no", descriptor_for(bare, "# sink", "setattr"))
    assert isinstance(result, NoSafeFix) and "no attribute allowlist can be established" in result.reason


@pytest.mark.parametrize("fixture", sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()) if FIXTURES.exists() else [])
def test_fixture_projects(fixture, tmp_path):
    root = tmp_path / fixture
    shutil.copytree(FIXTURES / fixture, root)
    src = (root / "app.py").read_text(encoding="utf-8")
    sink_line = next(line for line in src.split("\n") if "# sink" in line)
    call = next(c for c in attr_allowlist.SINKS if c + "(" in sink_line)
    expect = (root / "EXPECT").read_text(encoding="utf-8").strip() if (root / "EXPECT").exists() else "fix"
    result = FixEngine().propose(root, descriptor_for(src, "# sink", call))
    if expect == "fix":
        assert isinstance(result, FixProposal), getattr(result, "reason", result)
    else:
        assert isinstance(result, NoSafeFix) and expect in result.reason


# --------------------------------------------------------------------------------------------
# REAL behaviour: original vs fixed
# --------------------------------------------------------------------------------------------

def execute(source: str, root: Path, call: str):
    (root / "case.py").write_text(source, encoding="utf-8", newline="")
    return run_python("import case\nr = %s\nprint(repr(r))" % call, root)


def test_setattr_mass_assignment_is_blocked_but_normal_updates_work(tmp_path):
    out = fixed(PROFILE, "# sink", "setattr")
    src = dedent(PROFILE)
    original, patched = tmp_path / "o", tmp_path / "f"
    original.mkdir()
    patched.mkdir()
    for field, value in (("nickname", "neo"), ("bio", "hello")):
        a, b = execute(src, original, "case.update(%r, %r)" % (field, value)), execute(out, patched, "case.update(%r, %r)" % (field, value))
        assert a.returncode == 0 and (a.returncode, a.stdout) == (b.returncode, b.stdout)
    for field in ("is_admin", "pwned", "__class__", "_hidden", "update", ""):
        assert execute(src, original, "case.update(%r, 1)" % field).returncode == 0 or field in ("__class__",), field
        res = execute(out, patched, "case.update(%r, 1)" % field)
        assert res.returncode != 0 and "AttributeError" in res.stderr, (field, res.stdout)
    # the privilege flag is untouched after every blocked attempt
    after = execute(out, patched, "case.update('nickname', 'x')")
    assert "'is_admin': False" in after.stdout and "pwned" not in after.stdout


def test_sensitive_names_can_be_allowed_on_request(tmp_path):
    out = fixed(PROFILE, "# sink", "setattr", {"exclude_sensitive": False})
    root = tmp_path / "w"
    root.mkdir()
    res = execute(out, root, "case.update('is_admin', True)")
    assert res.returncode == 0 and "'is_admin': True" in res.stdout


GET_SOURCE = '''
from types import SimpleNamespace

ALLOWED_FIELDS = ("title", "author")
cfg = SimpleNamespace(title="T", author="A", secret_key="K", pysattr="CANARY")


def read(key):
    return getattr(cfg, key, "n/a")  # sink-get


def has(key):
    return hasattr(cfg, key)  # sink-has


def drop(key):
    delattr(cfg, key)  # sink-del
    return sorted(vars(cfg))
'''


def test_getattr_hasattr_delattr_follow_the_allowlist_and_behave_as_missing_otherwise(tmp_path):
    out = GET_SOURCE
    for marker, call in (("# sink-get", "getattr"), ("# sink-has", "hasattr"), ("# sink-del", "delattr")):
        out = fixed(out, marker, call)
    assert out.count("def _attr_name_allowed(") == 1
    original, patched = tmp_path / "o", tmp_path / "f"
    original.mkdir()
    patched.mkdir()
    for call in ("case.read('title')", "case.read('author')", "case.has('title')", "case.has('nope')",
                 "case.read('nope')"):
        a, b = execute(GET_SOURCE, original, call), execute(out, patched, call)
        assert (a.returncode, a.stdout) == (b.returncode, b.stdout), (call, b.stderr)
    # attributes outside the allowlist exist on the object but are not reachable any more
    assert "'CANARY'" in execute(GET_SOURCE, original, "case.read('pysattr')").stdout
    assert "'n/a'" in execute(out, patched, "case.read('pysattr')").stdout
    assert "'K'" in execute(GET_SOURCE, original, "case.read('secret_key')").stdout
    assert "'n/a'" in execute(out, patched, "case.read('secret_key')").stdout
    assert "'n/a'" in execute(out, patched, "case.read('__class__')").stdout
    assert "True" in execute(GET_SOURCE, original, "case.has('pysattr')").stdout
    assert "False" in execute(out, patched, "case.has('pysattr')").stdout
    res = execute(out, patched, "case.drop('secret_key')")
    assert res.returncode != 0 and "AttributeError" in res.stderr
    assert "secret_key" not in execute(GET_SOURCE, original, "case.drop('secret_key')").stdout
    ok = execute(out, patched, "case.drop('title')")
    assert ok.returncode == 0 and "'title'" not in ok.stdout


def test_getattr_without_a_default_raises_attribute_error_for_blocked_names(tmp_path):
    src = 'ALLOWED = ("a",)\n\n\nclass O:\n    a = 1\n    b = 2\n\n\ndef read(k):\n    return getattr(O(), k)  # sink\n'
    out = fixed(src, "# sink", "getattr")
    root = tmp_path / "w"
    root.mkdir()
    assert "1" in execute(out, root, "case.read('a')").stdout
    res = execute(out, root, "case.read('b')")
    assert res.returncode != 0 and "AttributeError" in res.stderr and "'b'" in res.stderr


def test_public_names_policy_blocks_dunder_and_private_names_only(tmp_path):
    src = ('class O:\n    def __init__(self):\n        self.title = "T"\n        self._private = "P"\n\n\n'
           'def read(k):\n    return getattr(O(), k, "n/a")  # sink\n')
    out = fixed(src, "# sink", "getattr", {"policy": "public-names"})
    root = tmp_path / "w"
    root.mkdir()
    assert "'T'" in execute(out, root, "case.read('title')").stdout
    for name in ("_private", "__class__", "__dict__"):
        assert "'n/a'" in execute(out, root, "case.read(%r)" % name).stdout, name
    assert "<class" in execute(src, root, "case.read('__class__')").stdout
    # it does not stop selection among public names: documented, never chosen automatically
    assert "'n/a'" in execute(out, root, "case.read('missing')").stdout


def test_policy_helper_directly():
    ns: Dict[str, Any] = {}
    exec(compile(POLICY, "policy", "exec"), ns)
    allowed = ns["_attr_name_allowed"]
    assert allowed("a", ("a", "b")) and allowed("a", {"a": 1}) and not allowed("c", ("a", "b"))
    assert not allowed(None, ("a",)) and not allowed(3, None) and not allowed("A", ("a",))
    assert allowed("title", None) and not allowed("_x", None) and not allowed("__class__", None)
