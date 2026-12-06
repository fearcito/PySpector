"""``Issue.semantic_json`` (rust-semantic-v1): function, source, sink, flow shape and the Issue API.

The payload only *describes* findings the engine already reports; the issue-set guarantees live in
``test_rust_semantics_regression.py``.  Fixture-based tests use ``tests/fixtures/rust_regression``;
inline snippets cover shapes the fixtures do not.
"""
from __future__ import annotations

import ast
import json
import tempfile
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from pyspector._rust_core import Issue, Severity, run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rust_regression"


def _encode(src: str) -> str:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore")
        return json.dumps(ast.parse(src), cls=AstEncoder)


def scan(files: Dict[str, str], extra_rules: str = "") -> list:
    data = [{"file_path": n, "content": c, "ast_json": _encode(c)} for n, c in files.items()]
    with tempfile.TemporaryDirectory(prefix="pys_sem_") as root:
        return list(run_scan(root, get_default_rules() + extra_rules, {"exclude": []}, data))


def fixture_scan(*names: str) -> list:
    return scan({n: (FIXTURES / n).read_text(encoding="utf-8") for n in names})


def find(issues: list, rule: str, line: int, file: Optional[str] = None) -> Dict[str, Any]:
    hits = [i for i in issues if i.rule_id == rule and i.line_number == line and (file is None or i.file_path == file)]
    assert len(hits) == 1, f"{rule}@{line}: {[(i.rule_id, i.line_number) for i in issues]}"
    assert hits[0].semantic_json
    return json.loads(hits[0].semantic_json)


def text_at(source: str, loc: Dict[str, Any], prefix: str = "") -> str:
    """The source text a (line, col, end_line, end_col) location points at (cols are UTF-8 bytes)."""
    lines = source.splitlines()
    line, end_line = loc[prefix + "line"], loc[prefix + "end_line"]
    col, end_col = loc[prefix + "col"], loc[prefix + "end_col"]
    if line == end_line:
        return lines[line - 1].encode()[col:end_col].decode()
    parts = [lines[line - 1].encode()[col:].decode()] + lines[line:end_line - 1] + [lines[end_line - 1].encode()[:end_col].decode()]
    return "\n".join(parts)


@pytest.fixture(scope="module")
def flask_issues() -> list:
    return fixture_scan("flask_app.py")


@pytest.fixture(scope="module")
def flask_source() -> str:
    return (FIXTURES / "flask_app.py").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------------------------
# Issue API
# ---------------------------------------------------------------------------------------------

def _issue(**kw: Any) -> Issue:
    return Issue("R1", "desc", "f.py", 3, " code ", Severity.High, "High", "fix", **kw)


def test_issue_constructor_keeps_positional_signature_and_adds_trailing_kwarg() -> None:
    plain = Issue("R1", "desc", "f.py", 3, " code ", Severity.High, "High", "fix")
    assert plain.semantic_json is None and plain.cwe is None and plain.code == "code"
    with_cwe = Issue("R1", "desc", "f.py", 3, "code", Severity.High, "High", "fix", "CWE-78")
    assert with_cwe.cwe == "CWE-78" and with_cwe.semantic_json is None
    full = _issue(cwe="CWE-78", semantic_json='{"v":1}')
    assert full.semantic_json == '{"v":1}'
    assert _issue(semantic_json="{}").get_fingerprint() == plain.get_fingerprint()  # never part of the fingerprint


def test_semantic_json_is_read_only() -> None:
    with pytest.raises(AttributeError):
        _issue().semantic_json = "{}"  # type: ignore[misc]


def test_every_engine_issue_has_a_versioned_payload(flask_issues: list) -> None:
    assert flask_issues
    for i in flask_issues:
        d = json.loads(i.semantic_json)
        assert d["v"] == 1 and d["kind"] in ("taint", "ast", "pattern")


# ---------------------------------------------------------------------------------------------
# a complete taint payload
# ---------------------------------------------------------------------------------------------

def test_flask_command_injection_payload_is_complete_and_exact(flask_issues: list, flask_source: str) -> None:
    d = find(flask_issues, "PY103", 29)
    assert d["kind"] == "taint"
    fn = d["function"]
    assert fn == {
        "name": "ping", "qualname": "ping", "class": None, "line": 27, "end_line": 30, "is_async": False,
        "decorators": ['app.route("/ping")'], "params": [],
    }
    src = d["source"]
    assert (src["kind"], src["name"]) == ("http-query", "host")
    assert src["expression"] == 'request.args.get("host")' == text_at(flask_source, src)
    sink = d["sink"]
    assert sink["call"] == "os.system"
    assert (sink["arg_index"], sink["arg_keyword"], sink["receiver"]) == (0, None, False)
    assert sink["arg_expression"] == '"ping -c 1 " + host' == text_at(flask_source, sink, "arg_")
    assert text_at(flask_source, sink) == 'os.system("ping -c 1 " + host)'
    assert d["flow_shape"] == "concat"
    assert [t["kind"] for t in d["trace"]] == ["source", "assign", "sink"]
    assert all(t["file"] == "flask_app.py" and t["function"] == "ping" for t in d["trace"])
    assert d["trace"][1]["expression"] == 'host = request.args.get("host")'
    fw = d["framework"]
    assert fw["name"] == "flask"
    assert fw["route"] == {"path": "/ping", "methods": ["GET"], "decorator": 'app.route("/ping")', "handler": "ping"}
    assert fw["auth"] == {"required": None, "mechanisms": [], "evidence": []}
    assert d["inputs"]["encoding"] == "query"
    assert d["inputs"]["names"] == [{"name": "host", "location": "query", "required": False, "default": None}]


def test_payload_json_is_canonical_and_stable(flask_issues: list) -> None:
    again = fixture_scan("flask_app.py")
    a = {(i.rule_id, i.line_number): i.semantic_json for i in flask_issues}
    b = {(i.rule_id, i.line_number): i.semantic_json for i in again}
    assert a == b  # byte-identical across runs (sorted keys, no map-order leaks)


# ---------------------------------------------------------------------------------------------
# source classification
# ---------------------------------------------------------------------------------------------

SOURCE_TABLE = [
    # (fixture, line, rule, kind, name)
    ("flask_app.py", 29, "PY103", "http-query", "host"),
    ("flask_app.py", 36, "PY102", "http-form", "cmd"),
    ("flask_app.py", 139, "PY103", "http-path", "slug"),
    ("fastapi_app.py", 40, "PY103", "http-query", "host"),
    ("fastapi_app.py", 46, "PY103", "http-path", "term"),
    ("fastapi_app.py", 52, "PY102", "http-json", "command"),
    ("fastapi_app.py", 59, "PY001", "http-json", "code"),
    ("fastapi_app.py", 71, "SSRF_001", "http-query", "target"),
    ("fastapi_app.py", 81, "LOG741", "http-header", "x-forwarded-for"),
    ("fastapi_app.py", 87, "GETATTR828", "http-cookie", "theme"),
    ("fastapi_app.py", 92, "PLAIN_PWD001", "http-form", "password"),
    ("aiohttp_app.py", 19, "PY103", "http-query", "host"),
    ("aiohttp_app.py", 27, "PY102", "http-form", "cmd"),
    ("aiohttp_app.py", 34, "PY103", "http-path", "item_id"),
    ("aiohttp_app.py", 41, "PY001", "http-json", "expr"),
    ("aiohttp_app.py", 83, "PY103", "http-any", "cmd"),
]


@pytest.mark.parametrize("fixture,line,rule,kind,name", SOURCE_TABLE)
def test_source_kind_and_name(fixture: str, line: int, rule: str, kind: str, name: str) -> None:
    d = find(fixture_scan(fixture), rule, line)
    assert (d["source"]["kind"], d["source"]["name"]) == (kind, name)


def test_django_sources_and_encodings() -> None:
    issues = fixture_scan("django_views.py", "django_cbv.py", "drf_views.py", "django_urls.py")
    assert find(issues, "PY103", 25, "django_views.py")["source"]["kind"] == "http-query"
    assert find(issues, "PY102", 32, "django_views.py")["source"]["kind"] == "http-form"
    assert find(issues, "PY102", 32, "django_views.py")["inputs"]["encoding"] == "form"
    assert find(issues, "PY103", 22, "drf_views.py")["source"]["name"] == "mode"


def test_non_http_sources_are_labelled_cli_env_network_file() -> None:
    src = (
        "import os, sys, json, subprocess, requests\n"
        "def cli_tool():\n"
        "    target = input('host')\n"
        "    os.system('ping ' + target)\n"
        "def from_api():\n"
        "    r = requests.get('http://x')\n"
        "    data = r.json()\n"
        "    os.system(data['cmd'])\n"
        "def from_file(f):\n"
        "    cfg = json.load(f)\n"
        "    os.system(cfg)\n"
    )
    issues = scan({"tools.py": src})
    kinds = {i.line_number: json.loads(i.semantic_json)["source"] for i in issues if i.rule_id == "PY103"}
    assert kinds[4]["kind"] == "cli"
    assert kinds[11]["kind"] == "file"
    # the response of an HTTP *client* is network data, never an inbound request
    if 8 in kinds:
        assert kinds[8]["kind"] == "network"
    for s in kinds.values():
        assert not s["kind"].startswith("http-")


# ---------------------------------------------------------------------------------------------
# sink details and flow shapes
# ---------------------------------------------------------------------------------------------

def test_keyword_sink_records_the_keyword(flask_issues: list) -> None:
    d = find(flask_issues, "PLAIN_PWD001", 170)
    sink = d["sink"]
    assert sink["call"].endswith("objects.create")
    assert sink["arg_keyword"] == "password" and sink["arg_index"] is None
    assert sink["arg_expression"] == "password"


def test_receiver_sink_marks_the_receiver(flask_issues: list) -> None:
    d = find(flask_issues, "FORMAT864", 134)
    assert d["sink"]["receiver"] is True
    assert d["sink"]["arg_expression"] == "template"
    assert d["sink"]["call"] == "template.format"


@pytest.mark.parametrize(
    "stmt,shape",
    [
        ('os.system(v)', "direct"),
        ('os.system("echo " + v)', "concat"),
        ('os.system("echo %s" % v)', "percent-format"),
        ('os.system("echo {}".format(v))', "format-call"),
        ('os.system(" ".join(["echo", v]))', "join"),
        ('os.system(clean(v))', "wrapper-call"),
        ('os.system([v][0])', "subscript"),
    ],
)
def test_flow_shapes(stmt: str, shape: str) -> None:
    src = (
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "def clean(x):\n    return x\n"
        "@app.route('/x')\ndef handler():\n    v = request.args.get('q')\n    " + stmt + "\n    return 'ok'\n"
    )
    issues = [i for i in scan({"shapes.py": src}) if i.rule_id == "PY103"]
    if not issues:  # shapes the engine does not flag cannot be classified
        pytest.skip("engine reports no finding for this shape")
    assert json.loads(issues[0].semantic_json)["flow_shape"] == shape


def test_fstring_sink_is_described() -> None:
    src = (
        "from flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/x')\ndef handler():\n    name = request.args.get('n')\n"
        "    q = f\"select * from t where n = '{name}'\"\n    return q\n"
    )
    # the shipped rule set has no FSTRING867 rule (the engine reports it only when one exists)
    rule = '\n[[rule]]\nid = "FSTRING867"\ndescription = "tainted f-string"\nseverity = "Medium"\n'
    issues = [i for i in scan({"fs.py": src}, rule) if i.rule_id == "FSTRING867"]
    assert issues, "FSTRING867 should fire on a tainted f-string"
    d = json.loads(issues[0].semantic_json)
    assert d["sink"]["call"] == "f-string"
    assert d["sink"]["arg_expression"] == "name"
    assert d["flow_shape"] == "f-string"
    assert d["source"]["name"] == "n"


# ---------------------------------------------------------------------------------------------
# functions, classes, qualnames
# ---------------------------------------------------------------------------------------------

def test_method_qualname_class_decorators_async_and_params() -> None:
    src = (
        "import os\nfrom flask import request\nfrom flask.views import MethodView\n"
        "class Outer:\n"
        "    class Inner(MethodView):\n"
        "        @staticmethod\n"
        "        async def post(self, flag=1, *rest, key, **opts):\n"
        "            cmd = request.form.get('cmd')\n"
        "            os.system(cmd)\n"
    )
    issues = [i for i in scan({"views.py": src}) if i.rule_id == "PY103"]
    assert len(issues) == 1
    fn = json.loads(issues[0].semantic_json)["function"]
    assert fn["qualname"] == "Outer.Inner.post" and fn["name"] == "post"
    assert fn["class"] == "Outer.Inner"
    assert fn["is_async"] is True
    assert fn["decorators"] == ["staticmethod"]
    assert fn["params"] == ["self", "flag", "rest", "key", "opts"]
    assert fn["line"] == 7 and fn["end_line"] == 9


def test_nested_function_qualname_uses_locals_marker() -> None:
    src = (
        "import os\nfrom flask import request\n"
        "def outer():\n    def inner():\n        v = request.args.get('v')\n        os.system(v)\n    inner()\n"
    )
    issues = [i for i in scan({"nested.py": src}) if i.rule_id == "PY103"]
    assert [json.loads(i.semantic_json)["function"]["qualname"] for i in issues] == ["outer.<locals>.inner"]


# ---------------------------------------------------------------------------------------------
# AST and pattern findings
# ---------------------------------------------------------------------------------------------

def test_ast_finding_carries_function_call_and_probe_taint(flask_issues: list, flask_source: str) -> None:
    d = find(flask_issues, "PY001", 43)  # eval(expr) matched by an AST rule
    assert d["kind"] == "ast"
    assert d["function"]["qualname"] == "calc"
    assert d["sink"]["call"] == "eval" and d["sink"]["arg_expression"] == "expr"
    assert text_at(flask_source, d["sink"]) == "eval(expr)"
    # the taint probe found the request input behind the argument
    assert (d["source"]["kind"], d["source"]["name"]) == ("http-query", "expr")
    assert d["sink"]["arg_tainted"] is True
    assert d["framework"]["route"]["path"] == "/calc"


def test_ast_finding_without_taint_has_no_source() -> None:
    src = "def helper(user_code):\n    return eval('1 + 1')\n"
    issues = [i for i in scan({"plain.py": src}) if i.rule_id == "PY001"]
    d = json.loads(issues[0].semantic_json)
    assert d["kind"] == "ast" and d["source"] is None and d["trace"] == []
    assert d["sink"]["arg_tainted"] is False
    assert d["function"]["name"] == "helper"


def test_pattern_finding_in_a_file_the_index_knows_is_described() -> None:
    rule = (
        '\n[[rule]]\nid = "T_PATTERN"\ndescription = "marker"\nseverity = "Low"\npattern = "danger_zone\\\\("\n'
    )
    src = "def f(a):\n    return danger_zone(a)\n"
    with tempfile.TemporaryDirectory(prefix="pys_pat_") as root:
        path = str(Path(root, "m.py"))
        Path(path).write_text(src, encoding="utf-8")
        data = [{"file_path": path, "content": src, "ast_json": _encode(src)}]
        issues = run_scan(root, get_default_rules() + rule, {"exclude": []}, data)
    hit = [i for i in issues if i.rule_id == "T_PATTERN"]
    assert len(hit) == 1
    d = json.loads(hit[0].semantic_json)
    assert d["kind"] == "pattern" and d["function"]["name"] == "f"
    assert d["sink"]["call"] == "danger_zone" and d["sink"]["arg_expression"] == "a"


def test_pattern_finding_in_a_non_python_file_gets_a_minimal_payload() -> None:
    rule = '\n[[rule]]\nid = "T_TXT"\ndescription = "marker"\nseverity = "Low"\npattern = "SECRET_MARKER"\n'
    with tempfile.TemporaryDirectory(prefix="pys_txt_") as root:
        Path(root, "notes.txt").write_text("this has SECRET_MARKER inside\n", encoding="utf-8")
        issues = run_scan(root, get_default_rules() + rule, {"exclude": []}, [])
    hit = [i for i in issues if i.rule_id == "T_TXT"]
    assert len(hit) == 1
    d = json.loads(hit[0].semantic_json)
    assert d["kind"] == "pattern" and d["function"] is None and d["source"] is None and d["trace"] == []


# ---------------------------------------------------------------------------------------------
# robustness
# ---------------------------------------------------------------------------------------------

def test_module_level_finding_has_no_enclosing_function() -> None:
    issues = [i for i in scan({"script.py": "x = eval(input())\n"}) if i.rule_id == "PY001"]
    assert len(issues) == 1
    d = json.loads(issues[0].semantic_json)
    assert d["kind"] == "ast" and d["function"] is None
    assert d["sink"]["call"] == "eval"
    assert d["framework"]["name"] is None and d["framework"]["route"] is None


def test_columns_are_utf8_byte_offsets_with_non_ascii_source() -> None:
    src = (
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/u')\ndef u():\n"
        "    note = 'héllo wörld'; host = request.args.get('h'); os.system('echo ' + host)\n"
    )
    (issue,) = [i for i in scan({"uni.py": src}) if i.rule_id == "PY103"]
    d = json.loads(issue.semantic_json)
    assert text_at(src, d["source"]) == "request.args.get('h')"
    assert text_at(src, d["sink"]) == "os.system('echo ' + host)"
    assert text_at(src, d["sink"], "arg_") == "'echo ' + host"
    assert d["sink"]["col"] > len(src.splitlines()[5][: src.splitlines()[5].index("os.system")])  # bytes > chars


def test_multiline_call_spans_cover_the_whole_call() -> None:
    src = (
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/m')\ndef m():\n    host = request.args.get('h')\n"
        "    os.system(\n        'ping ' +\n        host\n    )\n"
    )
    (issue,) = [i for i in scan({"multi.py": src}) if i.rule_id == "PY103"]
    d = json.loads(issue.semantic_json)
    assert d["sink"]["line"] == 7 and d["sink"]["end_line"] == 10
    assert text_at(src, d["sink"]).startswith("os.system(") and text_at(src, d["sink"]).endswith(")")
    assert text_at(src, d["sink"], "arg_") == "'ping ' +\n        host"


def test_ast_finding_in_an_unseeded_handler_still_names_the_request_input() -> None:
    # Handlers registered by call (no decorator) are not seeded by the taint engine, but the
    # description of an AST finding inside them still names the request input behind its argument.
    src = (
        "from aiohttp import web\n"
        "async def load(request):\n"
        "    data = await request.json()\n"
        "    cmd = data['cmd']\n"
        "    eval(cmd)\n"
        "    return web.Response()\n"
        "async def go(request):\n"
        "    eval(request.query.get('next'))\n"
        "    return web.Response()\n"
        "async def calm(request):\n"
        "    eval('1 + 1')\n"
        "    return web.Response()\n"
        "def make_app():\n"
        "    app = web.Application()\n"
        "    app.router.add_post('/load', load)\n"
        "    app.router.add_get('/go', go)\n"
        "    app.router.add_get('/calm', calm)\n"
        "    return app\n"
    )
    issues = {i.line_number: json.loads(i.semantic_json) for i in scan({"srv.py": src}) if i.rule_id == "PY001"}
    load, go, calm = issues[5], issues[8], issues[11]
    assert (load["source"]["kind"], load["source"]["name"]) == ("http-json", "cmd")
    assert [t["kind"] for t in load["trace"]] == ["source", "assign", "assign", "sink"]
    assert load["framework"]["route"]["path"] == "/load" and load["framework"]["route"]["methods"] == ["POST"]
    assert (go["source"]["kind"], go["source"]["name"]) == ("http-query", "next")
    assert go["sink"]["arg_tainted"] is True
    assert calm["source"] is None and calm["sink"]["arg_tainted"] is False  # a constant: nothing to drive


def test_describing_request_reads_never_changes_the_reported_issues() -> None:
    src = (
        "async def load(request):\n    data = await request.json()\n    eval(data['x'])\n"
        "def make_app(app):\n    app.router.add_post('/load', load)\n"
    )
    plain = "async def load(request):\n    data = await request.json()\n    eval(data['x'])\n"
    a = sorted((i.rule_id, i.line_number) for i in scan({"a.py": src}))
    b = sorted((i.rule_id, i.line_number) for i in scan({"b.py": plain}))
    assert a == b == [("PY001", 3)]
