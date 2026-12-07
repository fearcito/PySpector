"""Tests for the ``safe-deserialization`` operator: exact output, formatting preservation (CRLF, BOM, non-ASCII),
parse validity, REAL behaviour (benign documents/pickles load exactly as before; a YAML python tag, a
``__reduce__`` gadget or a jsonpickle ``py/reduce`` neither runs nor creates anything) and refusals (custom or
already-safe loaders, python tags in project YAML, unknown pickle contracts, unsupported options, marshal)."""
from __future__ import annotations

import ast
import pickle
import sys
import shutil
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators import deserialize
from pyspector.fix.operators.base import NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import dedent, make_descriptor, run_python, scratch_dir, write_project

OP = deserialize.OPERATOR_ID
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "fix" / "deserialize"
HELPER = deserialize.UNPICKLE_SOURCE.rstrip("\n")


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
                   keyword: Optional[str] = None, receiver: bool = False):
    line = next(i for i, t in enumerate(src.split("\n"), 1) if needle in t)
    desc = make_descriptor("app.py", line, call, family="deserialization", arg_index=index, arg_keyword=keyword,
                           **span_of(src, line, call, nth))
    desc.sink.argument.receiver = receiver
    return desc


def run_op(src: Any, needle: str, call: str, params: Optional[Dict[str, Any]] = None, *,
           root: Optional[Path] = None, extra_files: Optional[Dict[str, str]] = None, **kw: Any):
    raw = src if isinstance(src, bytes) else dedent(src).encode("utf-8")
    holder = root or scratch_dir()
    holder.mkdir(parents=True, exist_ok=True)
    (holder / "app.py").write_bytes(raw)
    for name, text in (extra_files or {}).items():
        (holder / name).parent.mkdir(parents=True, exist_ok=True)
        (holder / name).write_text(text, encoding="utf-8")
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


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

YAML_EXACT = [
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t, Loader=yaml.Loader)\n',
                 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load(t)\n', id="loader-keyword"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t, yaml.FullLoader)\n',
                 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load(t)\n', id="loader-positional"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t)\n',
                 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load(t)\n', id="no-loader"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(Loader=yaml.UnsafeLoader, stream=t)\n',
                 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load(stream=t)\n', id="loader-first-stream-keyword"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return list(yaml.load_all(t, Loader=yaml.Loader))\n',
                 'import yaml\n\n\ndef f(t):\n    return list(yaml.safe_load_all(t))\n', id="load-all"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.unsafe_load(t)\n',
                 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load(t)\n', id="unsafe-load"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.full_load(t)\n',
                 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load(t)\n', id="full-load"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.unsafe_load_all(t)\n',
                 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load_all(t)\n', id="unsafe-load-all"),
    pytest.param('import yaml as y\n\n\ndef f(t):\n    return y.load(t, Loader=y.CLoader)\n',
                 'import yaml as y\n\n\ndef f(t):\n    return y.safe_load(t)\n', id="aliased-module-cloader"),
    pytest.param('from yaml import load, Loader\n\n\ndef f(t):\n    return load(t, Loader=Loader)\n',
                 'from yaml import load, Loader\nimport yaml\n\n\ndef f(t):\n    return yaml.safe_load(t)\n',
                 id="from-import-adds-the-module-import"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(\n        t,\n        Loader=yaml.Loader,\n    )\n',
                 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load(\n        t,\n    )\n', id="multi-line-keeps-layout"),
    pytest.param('import yaml\n\n\ndef f(t):\n    data = yaml.load(t, Loader=yaml.Loader)  # keep me\n    return data\n',
                 'import yaml\n\n\ndef f(t):\n    data = yaml.safe_load(t)  # keep me\n    return data\n', id="trailing-comment"),
]


@pytest.mark.parametrize("source,expected", YAML_EXACT)
def test_yaml_exact_output(source, expected):
    import re
    line = next(l for l in source.split("\n") if re.search(r"\bload|full_load|unsafe_load", l) and "import" not in l)
    call = re.search(r"((?:\w+\.)?(?:unsafe_load_all|unsafe_load|full_load_all|full_load|load_all|load))\(", line).group(1)
    assert fixed(source, line.strip(), call) == expected


PICKLE_HEAD = 'import pickle\n'
PICKLE_SRC = '''import pickle


class Profile:
    def __init__(self, name):
        self.name = name


def dump(name):
    return pickle.dumps(Profile(name))


def load(blob):
    return pickle.loads(blob)  # sink
'''


def test_pickle_exact_output_with_a_visible_producer_class():
    out = fixed(PICKLE_SRC, "# sink", "pickle.loads")
    expected = ('import pickle\n\n\n' + HELPER + '\n\n\nclass Profile:\n    def __init__(self, name):\n        self.name = name\n\n\n'
                'def dump(name):\n    return pickle.dumps(Profile(name))\n\n\n'
                'def load(blob):\n    return _restricted_unpickle(blob, ((__name__, "Profile"),))  # sink\n')
    assert out == expected


PICKLE_EXACT = [
    pytest.param('import pickle\n\n\ndef f(b):\n    d = pickle.loads(b)\n    return d["a"]\n', "d = pickle.loads", "pickle.loads", {},
                 '    d = _restricted_unpickle(b)\n', id="data-only-subscript"),
    pytest.param('import pickle\n\n\ndef f(b):\n    d = pickle.loads(b)\n    return [k for k in d.keys()]\n', "d = pickle.loads",
                 "pickle.loads", {}, '    d = _restricted_unpickle(b)\n', id="data-only-methods"),
    pytest.param('import pickle\n\n\ndef f(b):\n    return "loaded: %r" % (pickle.loads(b),)\n', "return", "pickle.loads", {},
                 '    return "loaded: %r" % (_restricted_unpickle(b),)\n', id="data-only-percent-format"),
    pytest.param('import pickle\nimport base64\n\n\ndef f(raw):\n    obj = pickle.loads(base64.b64decode(raw))\n    return len(obj)\n',
                 "obj = pickle.loads", "pickle.loads", {}, '    obj = _restricted_unpickle(base64.b64decode(raw))\n',
                 id="nested-decode-argument"),
    pytest.param('import pickle\n\n\ndef f(fh):\n    return len(pickle.load(fh))\n', "return", "pickle.load", {},
                 '    return len(_restricted_unpickle(fh))\n', id="pickle-load-file"),
    pytest.param('import pickle as pk\n\n\ndef f(b):\n    return str(pk.loads(b))\n', "return", "pk.loads", {},
                 '    return str(_restricted_unpickle(b))\n', id="aliased-module"),
    pytest.param('from pickle import loads\n\n\ndef f(b):\n    return str(loads(b))\n', "return", "loads", {},
                 '    return str(_restricted_unpickle(b))\n', id="from-import"),
    pytest.param('import pickle\n\n\ndef f(b):\n    return pickle.loads(b)\n', "return", "pickle.loads",
                 {"allowed_classes": ["app.models.User", "decimal.Decimal"]},
                 '    return _restricted_unpickle(b, (("app.models", "User"), ("decimal", "Decimal")))\n',
                 id="recipe-allowed-classes"),
    pytest.param('import pickle\n\n\ndef f(b):\n    return pickle.loads(b)\n', "return", "pickle.loads",
                 {"allowed_classes": ["a.B"]}, '    return _restricted_unpickle(b, (("a", "B"),))\n', id="single-class"),
    pytest.param('import dill\n\n\ndef f(b):\n    return str(dill.loads(b))\n', "return", "dill.loads", {},
                 '    return str(_restricted_unpickle(b))\n', id="dill-loads"),
    pytest.param('import pickle\n\n\ndef f(b):\n    return pickle.loads(data=b)\n', "return", "pickle.loads",
                 {"allowed_classes": ["a.B"]}, None, id="keyword-data-is-refused-or-handled"),
]


@pytest.mark.parametrize("source,needle,call,params,line", [(p.values[0], p.values[1], p.values[2], p.values[3],
                                                            p.values[4]) for p in PICKLE_EXACT if p.values[4]],
                         ids=[p.id for p in PICKLE_EXACT if p.values[4]])
def test_pickle_exact_lines(source, needle, call, params, line):
    out = fixed(source, needle, call, params or None)
    assert line in out and out.count(HELPER) == 1
    ast.parse(out)


def test_keyword_data_argument_becomes_positional_for_the_helper():
    out = fixed('import pickle\n\n\ndef f(b):\n    return pickle.loads(data=b)\n', "return", "pickle.loads",
                {"allowed_classes": ["a.B"]})
    assert 'return _restricted_unpickle(b, (("a", "B"),))' in out


def test_json_exact_output():
    src = 'import jsonpickle\n\n\ndef f(t):\n    return jsonpickle.decode(t)["a"]\n'
    assert fixed(src, "return", "jsonpickle.decode") == 'import jsonpickle\nimport json\n\n\ndef f(t):\n    return json.loads(t)["a"]\n'
    already = 'import json\nimport jsonpickle\n\n\ndef f(t):\n    return jsonpickle.decode(t)["a"]\n'
    assert fixed(already, "return", "jsonpickle.decode") == 'import json\nimport jsonpickle\n\n\ndef f(t):\n    return json.loads(t)["a"]\n'
    wired = 'import marshal\n\n\ndef f(t):\n    return marshal.loads(t)["a"]\n'
    assert fixed(wired, "return", "marshal.loads", {"wire_format": "json"}) == \
        'import marshal\nimport json\n\n\ndef f(t):\n    return json.loads(t)["a"]\n'
    filed = 'import pickle\n\n\ndef f(fh):\n    return pickle.load(fh)["a"]\n'
    assert "json.load(fh)" in fixed(filed, "return", "pickle.load", {"wire_format": "json"})


# --------------------------------------------------------------------------------------------
# formatting preservation
# --------------------------------------------------------------------------------------------

def test_only_the_call_line_changes_for_yaml():
    src = dedent('''
        """Config."""
        import yaml

        # parse
        def load_config(text):
            x = 1  # keep
            return yaml.load(text, Loader=yaml.Loader)  # and this
        ''')
    out = fixed(src, "return yaml.load", "yaml.load")
    assert [l for l in src.split("\n") if l not in out.split("\n")] == ["    return yaml.load(text, Loader=yaml.Loader)  # and this"]
    assert "    return yaml.safe_load(text)  # and this" in out


def test_crlf_bom_and_non_ascii_are_preserved(tmp_path):
    src = ('﻿# -*- coding: utf-8 -*-\r\nimport yaml\r\n\r\ndef f(t):\r\n'
           '    café = "éé"; return yaml.load(t, Loader=yaml.Loader)  # ü\r\n')
    edit = run_op(src.encode("utf-8"), "return yaml.load", "yaml.load", root=tmp_path / "p")
    assert edit.encoding == "utf-8-sig" and "\n" not in edit.new_source.replace("\r\n", "")
    assert '; return yaml.safe_load(t)  # ü\r\n' in edit.new_source
    assert edit.new_source.encode(edit.encoding).startswith(b"\xef\xbb\xbf")
    psrc = ('﻿import pickle\r\n\r\ndef f(b):\r\n    café = "é"; return str(pickle.loads(b))  # ü\r\n')
    edit2 = run_op(psrc.encode("utf-8"), "return str", "pickle.loads", root=tmp_path / "q")
    assert "; return str(_restricted_unpickle(b))  # ü\r\n" in edit2.new_source
    assert "\n" not in edit2.new_source.replace("\r\n", "")


def test_pickle_helper_is_idempotent_and_goes_after_imports():
    src = dedent('''
        from __future__ import annotations

        import pickle


        def a(b):
            return str(pickle.loads(b))


        def c(b):
            return str(pickle.loads(b))
        ''')
    once = fixed(src, "return str(pickle.loads(b))", "pickle.loads")
    twice = fixed(once, "return str(pickle.loads(b))", "pickle.loads")
    assert once.index("from __future__") < once.index("def _restricted_unpickle")
    assert twice.count("def _restricted_unpickle(") == 1 and twice.count("_restricted_unpickle(b)") == 2


def test_helper_goes_directly_after_the_import_block():
    src = 'from pickle import loads\n\n\ndef f(b):\n    return str(loads(b))\n'
    assert fixed(src, "return", "loads").startswith("from pickle import loads\n\n\ndef _restricted_unpickle")


def test_a_conflicting_helper_is_refused():
    src = 'import pickle\n\n\ndef _restricted_unpickle(a, b=()):\n    return a\n\n\ndef f(b):\n    return str(pickle.loads(b))\n'
    assert "already defined differently" in refusal(src, "return str", "pickle.loads")


# --------------------------------------------------------------------------------------------
# parameters
# --------------------------------------------------------------------------------------------

def test_parameter_validation():
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"wire_format": "xml"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"allowed_classes": "a.B"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"allowed_classes": ["x"] * 65})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"loader": "safe"})
    assert registry.validate_params(OP, {}) == {"wire_format": "auto"}
    assert "not a dotted module.Class path" in refusal(
        'import pickle\n\n\ndef f(b):\n    return pickle.loads(b)\n', "return", "pickle.loads",
        {"allowed_classes": ["os.system; evil"]})
    assert "not a dotted module.Class path" in refusal(
        'import pickle\n\n\ndef f(b):\n    return pickle.loads(b)\n', "return", "pickle.loads", {"allowed_classes": ["Plain"]})


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSE = [
    pytest.param('import yaml\n\n\nclass MyLoader(yaml.SafeLoader):\n    pass\n\n\ndef f(t):\n    return yaml.load(t, Loader=MyLoader)\n',
                 "return yaml.load", "yaml.load", {}, "custom loader is never replaced", id="custom-loader"),
    pytest.param('import yaml\n\n\ndef f(t, loader):\n    return yaml.load(t, Loader=loader)\n',
                 "return yaml.load", "yaml.load", {}, "custom loader is never replaced", id="loader-variable"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t, Loader=yaml.SafeLoader)\n',
                 "return yaml.load", "yaml.load", {}, "already safe", id="already-safe-loader"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t, Loader=yaml.CSafeLoader)\n',
                 "return yaml.load", "yaml.load", {}, "already safe", id="already-safe-c-loader"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t, yaml.Loader, extra=1)\n',
                 "return yaml.load", "yaml.load", {}, "unsupported arguments", id="unknown-keyword"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t, yaml.Loader, 3)\n',
                 "return yaml.load", "yaml.load", {}, "unsupported arguments", id="third-positional"),
    pytest.param('import yaml\n\n\ndef f(t, kw):\n    return yaml.load(t, **kw)\n',
                 "return yaml.load", "yaml.load", {}, "*args", id="kwargs"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t, Loader=yaml.Loader)\n',
                 "return yaml.load", "yaml.load", {"index": 1}, "not the serialized data", id="descriptor-names-the-loader"),
    pytest.param('import yaml\n\n\ndef f(t):\n    return yaml.load(t, Loader=yaml.Loader)\n',
                 "return yaml.load", "yaml.load", {"receiver": True}, "not the serialized data", id="descriptor-receiver"),
    pytest.param('import pickle\n\n\ndef f(b):\n    return pickle.loads(b)\n',
                 "return pickle.loads", "pickle.loads", {}, "expected classes are not statically visible",
                 id="pickle-with-unknown-contract"),
    pytest.param('import pickle\n\n\ndef f(b):\n    obj = pickle.loads(b)\n    obj.run()\n    return 1\n',
                 "obj = pickle", "pickle.loads", {}, "expected classes are not statically visible",
                 id="pickle-value-is-used-as-an-object"),
    pytest.param('import pickle\n\n\ndef f(b):\n    obj = pickle.loads(b)\n    return helper(obj)\n',
                 "obj = pickle", "pickle.loads", {}, "expected classes are not statically visible",
                 id="pickle-value-is-passed-on"),
    pytest.param('import pickle\n\n\ndef f(b):\n    obj = pickle.loads(b)\n    obj = obj.x\n    return len(obj)\n',
                 "obj = pickle", "pickle.loads", {}, "expected classes are not statically visible",
                 id="pickle-name-rebound"),
    pytest.param('import pickle\n\n\ndef f(b):\n    return pickle.loads(b, encoding="latin1")\n',
                 "return pickle.loads", "pickle.loads", {}, "unsupported options", id="pickle-encoding-option"),
    pytest.param('import pickle\n\n\ndef f(b):\n    return pickle.loads(b, fix_imports=False)\n',
                 "return pickle.loads", "pickle.loads", {}, "unsupported options", id="pickle-fix-imports-option"),
    pytest.param('import pickle\nfrom other import Thing\n\n\ndef d(x):\n    return pickle.dumps(Thing(x))\n\n\ndef f(b):\n    return pickle.loads(b)\n',
                 "return pickle.loads", "pickle.loads", {}, "expected classes are not statically visible",
                 id="producer-class-is-imported-not-visible"),
    pytest.param('import marshal\n\n\ndef f(b):\n    return marshal.loads(b)["a"]\n',
                 "return marshal.loads", "marshal.loads", {}, "marshal has no restricted loader", id="marshal-auto"),
    pytest.param('import jsonpickle\n\n\ndef f(t):\n    obj = jsonpickle.decode(t)\n    return obj.method()\n',
                 "obj = jsonpickle", "jsonpickle.decode", {}, "not JSON-like", id="jsonpickle-used-as-object"),
    pytest.param('import jsonpickle\n\n\ndef f(t):\n    return jsonpickle.decode(t, keys=True)["a"]\n',
                 "return jsonpickle", "jsonpickle.decode", {}, "unsupported options", id="jsonpickle-options"),
    pytest.param('import pickle\n\n\ndef f(b):\n    return pickle.loads(b).x\n',
                 "return pickle", "pickle.loads", {"wire_format": "json"}, "not JSON-like",
                 id="json-mode-still-needs-the-usage-check"),
    pytest.param('import pickle\n\n\ndef f(*args):\n    return pickle.loads(*args)\n',
                 "return pickle", "pickle.loads", {}, "*args", id="star-args"),
]


@pytest.mark.parametrize("source,needle,call,kw,reason", REFUSE)
def test_refusals(source, needle, call, kw, reason):
    params = {k: v for k, v in kw.items() if k in ("wire_format", "allowed_classes")}
    desc = {k: v for k, v in kw.items() if k not in params}
    assert reason in refusal(source, needle, call, params or None, **desc)


def test_yaml_python_tags_in_the_project_block_safe_load(tmp_path):
    src = 'import yaml\n\n\ndef f(t):\n    return yaml.load(t, Loader=yaml.Loader)\n'
    for name, text in (("data/objects.yaml", "a: !!python/object:builtins.object {}\n"),
                       ("conf.yml", "x: !!python/tuple [1, 2]\n"),
                       ("conf.yaml.j2", "x: !!python/name:os.getcwd\n"),
                       ("helper.py", 'DOC = """a: !!python/object:builtins.object {}"""\n')):
        reason = refusal(src, "return yaml.load", "yaml.load", root=tmp_path / name.replace("/", "_"),
                         extra_files={name: text})
        assert "python tags" in reason and name.split("/")[-1] in reason
    # tests (security checks with payload strings) and unrelated files do not count
    out = fixed(src, "return yaml.load", "yaml.load", root=tmp_path / "ok", extra_files={
        "tests/check_payloads.py": 'PAYLOAD = "!!python/object/apply:os.system"\n', "notes.md": "!!python/ is dangerous\n",
        "conf.yml": "a: 1\n"})
    assert "yaml.safe_load(t)" in out


def test_unrelated_calls_do_not_match():
    src = 'import yaml\n\n\ndef f(t):\n    return yaml.safe_load(t)\n'
    holder = scratch_dir()
    (holder / "app.py").write_text(src)
    ctx = build_context(holder, descriptor_for(src, "return yaml", "yaml.safe_load"))
    assert registry.get(OP).match(ctx) is None


# --------------------------------------------------------------------------------------------
# registry / engine
# --------------------------------------------------------------------------------------------

def test_registered_for_deserialization():
    op = registry.get(OP)
    assert op is deserialize.OPERATOR and op.families == ("deserialization",)
    assert op in registry.for_family("deserialization")


def test_fix_engine_proposes_and_refuses(tmp_path):
    src = 'import yaml\n\n\ndef f(t):\n    return yaml.load(t, Loader=yaml.Loader)  # sink\n'
    write_project(tmp_path / "ok", {"app.py": src})
    proposal = FixEngine().propose(tmp_path / "ok", descriptor_for(src, "# sink", "yaml.load", index=0))
    assert isinstance(proposal, FixProposal) and proposal.operator == OP and "yaml.safe_load(t)" in proposal.diff
    bare = 'import pickle\n\n\ndef f(b):\n    return pickle.loads(b)  # sink\n'
    write_project(tmp_path / "no", {"app.py": bare})
    result = FixEngine().propose(tmp_path / "no", descriptor_for(bare, "# sink", "pickle.loads", index=0))
    assert isinstance(result, NoSafeFix) and "expected classes are not statically visible" in result.reason


@pytest.mark.parametrize("fixture", sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()) if FIXTURES.exists() else [])
def test_fixture_projects(fixture, tmp_path):
    root = tmp_path / fixture
    shutil.copytree(FIXTURES / fixture, root)
    src = (root / "app.py").read_text(encoding="utf-8")
    sink_line = next(line for line in src.split("\n") if "# sink" in line)
    call = next(c for c in ("yaml.load", "pickle.loads", "pickle.load") if c + "(" in sink_line)
    expect = (root / "EXPECT").read_text(encoding="utf-8").strip() if (root / "EXPECT").exists() else "fix"
    result = FixEngine().propose(root, descriptor_for(src, "# sink", call))
    if expect == "fix":
        assert isinstance(result, FixProposal), getattr(result, "reason", result)
    else:
        assert isinstance(result, NoSafeFix) and expect in result.reason


# --------------------------------------------------------------------------------------------
# REAL behaviour: original vs fixed
# --------------------------------------------------------------------------------------------

def execute(source: str, root: Path, call: str, *, stubs: bool = False):
    root.mkdir(parents=True, exist_ok=True)
    (root / "case.py").write_bytes(source.encode("utf-8"))
    if stubs:
        write_stubs(root)
    return run_python("import case\nr = %s\nprint(repr(r))" % call, root)


def write_stubs(root: Path) -> None:
    (root / "jsonpickle.py").write_text(
        "import builtins\nimport json\n\n\ndef decode(string, **kw):\n    obj = json.loads(string)\n"
        "    if isinstance(obj, dict) and 'py/reduce' in obj:\n        func, args = obj['py/reduce']\n"
        "        return getattr(builtins, func['py/function'].split('.')[-1])(*args['py/tuple'])\n    return obj\n",
        encoding="utf-8")
    (root / "dill.py").write_text("from pickle import load, loads  # noqa: F401\n", encoding="utf-8")


class Instance:
    """A module-level class (picklable) for the helper tests."""


def gadget(marker: str) -> bytes:
    """A pickle whose reconstruction calls ``builtins.open(marker, 'w')`` (creates an empty file: harmless)."""
    class _Gadget:
        def __reduce__(self):
            return (open, (marker, "w"))

    return pickle.dumps(_Gadget())


def test_yaml_load_is_safe_but_reads_ordinary_documents_identically(tmp_path):
    source = dedent('''
        import yaml


        def parse(text):
            return yaml.load(text, Loader=yaml.Loader)  # sink
        ''')
    out = fixed(source, "# sink", "yaml.load")
    original, patched = tmp_path / "o", tmp_path / "f"
    docs = ["a: 1\nb: [1, 2, {c: d}]\n", "- x\n- y\n", "plain", "", "k: 'quoted'\nn: null\nd: 2020-01-02\n"]
    for doc in docs:
        a, b = execute(source, original, "case.parse(%r)" % doc), execute(out, patched, "case.parse(%r)" % doc)
        assert a.returncode == 0 and (a.returncode, a.stdout) == (b.returncode, b.stdout), (doc, b.stderr)
    marker_o, marker_f = original / "PWNED", patched / "PWNED"
    payload = '!!python/object/apply:builtins.open ["%s", "w"]' % "%s"
    a = execute(source, original, "case.parse(%r)" % (payload % marker_o))
    assert a.returncode == 0 and marker_o.exists(), a.stderr          # the original runs the gadget
    b = execute(out, patched, "case.parse(%r)" % (payload % marker_f))
    assert b.returncode != 0 and "ConstructorError" in b.stderr and not marker_f.exists()


def test_yaml_load_all_and_unsafe_load_variants_are_blocked_too(tmp_path):
    source = dedent('''
        import yaml


        def many(text):
            return list(yaml.load_all(text, Loader=yaml.FullLoader))  # sink-all


        def one(text):
            return yaml.unsafe_load(text)  # sink-one
        ''')
    out = fixed(fixed(source, "# sink-all", "yaml.load_all"), "# sink-one", "yaml.unsafe_load")
    original, patched = tmp_path / "o", tmp_path / "f"
    assert "[1, 2]" in execute(out, patched, "case.many('1\\n---\\n2\\n')").stdout
    assert "{'a': 1}" in execute(out, patched, "case.one('a: 1')").stdout
    payload = '!!python/object/apply:builtins.open ["%s", "w"]'
    assert execute(source, original, "case.one(%r)" % (payload % (original / "P1"))).returncode == 0 \
        and (original / "P1").exists()
    res = execute(out, patched, "case.one(%r)" % (payload % (patched / "P1")))
    assert res.returncode != 0 and not (patched / "P1").exists()
    res = execute(out, patched, "case.many(%r)" % (payload % (patched / "P2")))
    assert res.returncode != 0 and not (patched / "P2").exists()


PICKLE_CASE = dedent('''
    import pickle


    class Profile:
        def __init__(self, name):
            self.name = name

        def __repr__(self):
            return "Profile(%r)" % self.name


    class Other:
        pass


    def dump(name):
        return pickle.dumps(Profile(name))


    def load(blob):
        return pickle.loads(blob)  # sink


    def show(blob):
        return repr(load(blob))
    ''')


def test_pickle_with_a_visible_class_allows_that_class_and_blocks_gadgets(tmp_path):
    out = fixed(PICKLE_CASE, "# sink", "pickle.loads")
    original, patched = tmp_path / "o", tmp_path / "f"
    for root, src in ((original, PICKLE_CASE), (patched, out)):
        res = execute(src, root, "case.show(case.dump('neo'))")
        assert res.returncode == 0 and "Profile('neo')" in res.stdout, (src is out, res.stderr)
    # builtin data pickles keep working
    blob_ok = pickle.dumps({"a": [1, 2.5, "x", None, True], "s": {1, 2}, "t": (1, 2)})
    for root, src in ((original, PICKLE_CASE), (patched, out)):
        res = execute(src, root, "case.load(%r)" % blob_ok)
        assert res.returncode == 0 and "'s': {1, 2}" in res.stdout
    # a gadget runs in the original and not in the fixed code
    marker_o, marker_f = original / "PWNED", patched / "PWNED"
    assert execute(PICKLE_CASE, original, "case.load(%r)" % gadget(str(marker_o))).returncode == 0 and marker_o.exists()
    res = execute(out, patched, "case.load(%r)" % gadget(str(marker_f)))
    assert res.returncode != 0 and "UnpicklingError" in res.stderr and not marker_f.exists()
    # a class that the module never pickles is not allowed either
    other = pickle.dumps(__import__("collections").OrderedDict(a=1))
    assert execute(out, patched, "case.load(%r)" % other).returncode == 0         # inert data class: allowed
    res = execute(out, patched, "case.load(%r)" % pickle.dumps(object()))
    assert res.returncode != 0 and "UnpicklingError" in res.stderr


def test_pickle_used_as_plain_data_only_accepts_builtin_data(tmp_path):
    source = dedent('''
        import base64
        import pickle


        def load(raw):
            obj = pickle.loads(base64.b64decode(raw))  # sink
            return "loaded: %r" % (obj,)
        ''')
    import base64
    out = fixed(source, "# sink", "pickle.loads")
    original, patched = tmp_path / "o", tmp_path / "f"
    benign = base64.b64encode(pickle.dumps({"status": "ok", "token": "t"})).decode()
    a, b = execute(source, original, "case.load(%r)" % benign), execute(out, patched, "case.load(%r)" % benign)
    assert a.returncode == 0 and (a.returncode, a.stdout) == (b.returncode, b.stdout)
    evil = base64.b64encode(gadget(str(original / "PWNED"))).decode()
    assert execute(source, original, "case.load(%r)" % evil).returncode == 0 and (original / "PWNED").exists()
    evil2 = base64.b64encode(gadget(str(patched / "PWNED"))).decode()
    res = execute(out, patched, "case.load(%r)" % evil2)
    assert res.returncode != 0 and "UnpicklingError" in res.stderr and not (patched / "PWNED").exists()
    for protocol in (0, 1, 2, 3, 4):                      # every protocol of plain data still loads
        blob = base64.b64encode(pickle.dumps({"a": [1, 2], "b": "x"}, protocol=protocol)).decode()
        assert execute(out, patched, "case.load(%r)" % blob).returncode == 0, protocol


def test_pickle_load_from_a_file_and_recipe_allowed_classes(tmp_path):
    source = dedent('''
        import pickle


        def read(path):
            with open(path, "rb") as fh:
                return pickle.load(fh)  # sink


        class Widget:
            pass
        ''')
    out = fixed(source, "# sink", "pickle.load", {"allowed_classes": ["case.Widget"]})
    assert '_restricted_unpickle(fh, (("case", "Widget"),))' in out
    root = tmp_path / "f"
    root.mkdir()
    (root / "data.pkl").write_bytes(pickle.dumps([1, 2, 3]))
    (root / "evil.pkl").write_bytes(gadget(str(root / "PWNED")))
    res = execute(out, root, "case.read('data.pkl')")
    assert res.returncode == 0 and "[1, 2, 3]" in res.stdout
    res = execute(out, root, "case.read('evil.pkl')")
    assert res.returncode != 0 and "UnpicklingError" in res.stderr and not (root / "PWNED").exists()
    # the allowed class itself loads (Widget lives in module "case")
    ok = execute(out + "\n\ndef make():\n    import pickle as p\n    return p.dumps(Widget())\n", root,
                 "type(case.pickle.loads(case.make())).__name__")
    assert ok.returncode == 0 and "Widget" in ok.stdout


def test_jsonpickle_and_dill_and_marshal_json_mode(tmp_path):
    jp = dedent('''
        import jsonpickle


        def load(text):
            data = jsonpickle.decode(text)  # sink
            return repr(data)
        ''')
    out = fixed(jp, "# sink", "jsonpickle.decode")
    original, patched = tmp_path / "o", tmp_path / "f"
    benign = '{"a": [1, 2]}'
    a, b = (execute(jp, original, "case.load(%r)" % benign, stubs=True), execute(out, patched, "case.load(%r)" % benign, stubs=True))
    assert a.returncode == 0 and (a.returncode, a.stdout) == (b.returncode, b.stdout)
    evil = '{"py/reduce": [{"py/function": "builtins.open"}, {"py/tuple": ["%s", "w"]}]}'
    assert execute(jp, original, "case.load(%r)" % (evil % (original / "PWNED")), stubs=True).returncode == 0
    assert (original / "PWNED").exists()
    res = execute(out, patched, "case.load(%r)" % (evil % (patched / "PWNED")), stubs=True)
    assert res.returncode == 0 and not (patched / "PWNED").exists()          # now just a plain dict
    dl = dedent('''
        import dill


        def load(blob):
            data = dill.loads(blob)  # sink
            return sorted(data)
        ''')
    out_dl = fixed(dl, "# sink", "dill.loads")
    root = tmp_path / "d"
    res = execute(out_dl, root, "case.load(%r)" % pickle.dumps({"b": 1, "a": 2}), stubs=True)
    assert res.returncode == 0 and "['a', 'b']" in res.stdout
    res = execute(out_dl, root, "case.load(%r)" % gadget(str(root / "PWNED")), stubs=True)
    assert res.returncode != 0 and not (root / "PWNED").exists()
    ms = dedent('''
        import marshal


        def load(text):
            return marshal.loads(text)["a"]  # sink
        ''')
    out_ms = fixed(ms, "# sink", "marshal.loads", {"wire_format": "json"})
    res = execute(out_ms, root, "case.load(%r)" % '{"a": 5}')
    assert res.returncode == 0 and "5" in res.stdout


def test_restricted_unpickler_helper_directly(tmp_path):
    ns: Dict[str, Any] = {"__name__": "helper_ns"}
    exec(compile(HELPER, "helper", "exec"), ns)
    helper = ns["_restricted_unpickle"]
    import collections
    import datetime
    import decimal
    import io
    import uuid
    data = {"a": [1, 2], "d": datetime.datetime(2020, 1, 2), "n": decimal.Decimal("1.5"),
            "u": uuid.UUID(int=7), "o": collections.OrderedDict(x=1), "s": {1}, "f": frozenset([2]),
            "b": bytearray(b"x"), "c": 1 + 2j, "dt": datetime.timedelta(1)}
    for protocol in (2, 3, 4, 5):
        assert helper(pickle.dumps(data, protocol=protocol)) == data, protocol
    plain = {"a": [1, 2.5, "x", None, True], "t": (1, 2)}
    for protocol in (0, 1):                  # plain data only there
        assert helper(pickle.dumps(plain, protocol=protocol)) == plain, protocol
    with pytest.raises(pickle.UnpicklingError):           # protocol 0/1 instances need copyreg._reconstructor
        helper(pickle.dumps(Instance(), protocol=0), ((__name__, "Instance"),))
    assert helper(io.BytesIO(pickle.dumps([1, 2]) + b"trailing")) == [1, 2]
    with pytest.raises(pickle.UnpicklingError):
        helper(gadget(str(tmp_path / "PWNED")))
    assert not (tmp_path / "PWNED").exists()
    with pytest.raises(pickle.UnpicklingError):
        helper(pickle.dumps(__import__("os").getcwd))        # a builtin function is a global too
    with pytest.raises(pickle.UnpicklingError):
        helper(pickle.dumps(Path))                           # classes need an explicit allowance
    assert helper(pickle.dumps(Path), (("pathlib", "Path"),)) is Path
    with pytest.raises(TypeError):
        helper("not bytes")


def test_an_allowed_class_pickled_under_its_defining_submodule_is_accepted_without_new_imports(monkeypatch):
    import types

    ns: Dict[str, Any] = {"__name__": "helper_ns"}
    exec(compile(HELPER, "helper", "exec"), ns)
    helper = ns["_restricted_unpickle"]

    class Thing:
        pass

    pkg = types.ModuleType("pkgx")
    sub = types.ModuleType("pkgx._impl")
    Thing.__module__, Thing.__qualname__ = "pkgx._impl", "Thing"
    sub.Thing = Thing
    pkg.Thing = Thing                                   # re-exported, as pathlib re-exports pathlib._local.Path
    monkeypatch.setitem(sys.modules, "pkgx", pkg)
    monkeypatch.setitem(sys.modules, "pkgx._impl", sub)
    data = pickle.dumps(Thing)                          # recorded as pkgx._impl.Thing
    assert helper(data, (("pkgx", "Thing"),)) is Thing
    with pytest.raises(pickle.UnpicklingError):
        helper(data)                                    # still needs the explicit allowance
    other = types.ModuleType("pkgx._evil")
    other.Thing = type("Thing", (), {})
    monkeypatch.setitem(sys.modules, "pkgx._evil", other)
    with pytest.raises(pickle.UnpicklingError):         # same name, another object: refused
        helper(b"\x80\x04\x95\x1a\x00\x00\x00\x00\x00\x00\x00\x8c\tpkgx._evil\x94\x8c\x05Thing\x94\x93\x94.",
               (("pkgx", "Thing"),))
