"""Django adapter: resolve_route, variants and build_request (exact request construction)."""
from __future__ import annotations

import ast
import json
import shutil
import textwrap
import warnings
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from pyspector.findings.model import (
    ArgumentInfo,
    AuthContext,
    EntryContext,
    FindingDescriptor,
    InputSpec,
    Location,
    RouteContext,
    SinkInfo,
    SourceInfo,
)
from pyspector.verify.adapters.base import AppModel, RouteSpec
from pyspector.verify.adapters.django import ADAPTER

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "django"


def fixture(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def discover(root: Path) -> AppModel:
    return ADAPTER.discover(root, ADAPTER.detect_all(root)[0])


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


def line_of(root: Path, rel: str, snippet: str) -> int:
    for i, text in enumerate((root / rel).read_text().splitlines(), 1):
        if snippet in text:
            return i
    raise AssertionError("snippet %r not found in %s" % (snippet, rel))


def descriptor(root: Path, rel: str, snippet: str, *, kind: Optional[str], name: Optional[str] = None,
               expression: str = "", function: Optional[str] = None, route: Optional[RouteContext] = None,
               required_inputs: Optional[List[InputSpec]] = None, call: str = "os.system") -> FindingDescriptor:
    line = line_of(root, rel, snippet)
    return FindingDescriptor(
        finding_id="pys1-0000000000000000", fingerprint="fp", rule_id="R1", family="command-injection",
        sink_family="os-system", classification="causal",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line), function=function,
                      argument=ArgumentInfo(index=0, expression="value")),
        file_path=rel, line_number=line,
        source=SourceInfo(expression=expression, kind=kind, name=name) if kind else None,
        entry=EntryContext(framework="django", route=route, authentication=AuthContext()),
        required_inputs=required_inputs or [])


def route_for(app: AppModel, path: str, method: Optional[str] = None) -> RouteSpec:
    for r in app.routes:
        if r.path == path and (method is None or method in r.methods):
            return r
    raise AssertionError("route %s not found" % path)


# --------------------------------------------------------------------------------------------
# resolve_route
# --------------------------------------------------------------------------------------------

def test_resolve_by_file_line_containment(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    expected = {
        "VULN:ping": ("/shop/ping/", "ping"), "VULN:lookup": ("/shop/lookup/<path:name>/", "lookup"),
        "VULN:form": ("/shop/run/", "run_form"), "VULN:json": ("/shop/scan/", "run_json"),
        "VULN:header": ("/shop/trace/", "trace_header")}
    for marker, (path, handler) in expected.items():
        d = descriptor(root, "shop/views.py", marker, kind="http-query", name="x", function=handler)
        r = ADAPTER.resolve_route(app, d)
        assert r is not None and (r.path, r.handler) == (path, handler), marker


def test_resolve_drf_viewsets_hooks_and_mixins(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)

    def resolve(rel: str, marker: str, function: Optional[str] = None) -> RouteSpec:
        r = ADAPTER.resolve_route(app, descriptor(root, rel, marker, kind="http-json", name="host", function=function))
        assert r is not None, marker
        return r

    r = resolve("api/views.py", "VULN:viewset-action", "ToolViewSet.run")
    assert (r.path, r.methods, r.handler_qualname) == ("/api/v1/tools/<pk>/run/", ["POST"], "ToolViewSet.run")
    r = resolve("api/views.py", "VULN:model-viewset-hook", "JobViewSet.perform_create")
    assert (r.path, r.methods, r.handler_qualname) == ("/api/v1/jobs/", ["POST"], "JobViewSet.create")   # not list
    r = resolve("api/views.py", "VULN:apiview-post", "ScanView.post")
    assert (r.path, r.methods) == ("/api/v1/scan/", ["POST"])
    r = resolve("api/views.py", "VULN:api-view-path", "echo_token")
    assert r.path == "/api/v1/echo/<path:token>/"
    r = resolve("api/views.py", "VULN:nested-post", "NestedCommand.post")
    assert r.path == "/api/v1/nested/cmd/"
    r = resolve("accounts/views.py", "VULN:formview-hook", "ExecView.form_valid")
    assert (r.path, r.methods, r.handler_qualname) == ("/accounts/tools/<int:pk>/exec/", ["POST"], "ExecView.post")
    r = resolve("accounts/views.py", "VULN:legacy-re-path", "legacy_run")
    assert r.path == "/legacy/(?P<code>[a-z]{3})/run/"
    r = resolve("accounts/views.py", "VULN:login-required-post", "AdminTool.post")
    assert (r.path, r.auth_required) == ("/accounts/admin-tool/", True)


def test_resolve_factory_cbv_and_helper_module(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    app = discover(root)
    r = ADAPTER.resolve_route(app, descriptor(root, "tools/views.py", "VULN:cbv-post", kind="http-form", name="host",
                                              function="RunView.post", call="subprocess.call"))
    assert (r.path, r.methods) == ("/tools/run/", ["POST"])
    r = ADAPTER.resolve_route(app, descriptor(root, "tools/runner.py", "VULN:helper", kind="http-query",
                                              name="target", function="run_echo"))
    assert r is not None and r.path == "/tools/status/"              # the sink lives in a helper module
    single = fixture(tmp_path, "cmd_single_file")
    r = ADAPTER.resolve_route(discover(single), descriptor(single, "app.py", "VULN:single", kind="http-query",
                                                           name="host", function="ping"))
    assert r.path == "/ping/"


def test_resolve_prefers_entry_route_among_multiple_registrations(tmp_path: Path):
    root = tmp_path / "multi"
    root.mkdir()
    write(root, "requirements.txt", "django\n")
    write(root, "manage.py", "import django\n")
    write(root, "proj/__init__.py", "")
    write(root, "proj/settings.py", 'INSTALLED_APPS = []\nROOT_URLCONF = "proj.urls"\n')
    write(root, "proj/urls.py", '''
        from django.urls import path
        from . import views
        urlpatterns = [path("one/", views.run), path("two/<int:n>/", views.run)]
    ''')
    write(root, "proj/views.py", '''
        import os

        def run(request, n=0):
            os.system("echo " + request.GET["x"])
    ''')
    app = discover(root)
    base = descriptor(root, "proj/views.py", "os.system", kind="http-query", name="x", function="run")
    assert ADAPTER.resolve_route(app, base).path == "/one/"          # shortest path wins a tie
    for wanted in ("/two/<int:n>/", "/two/(?P<n>\\d+)/", "two/<n>"):
        d = descriptor(root, "proj/views.py", "os.system", kind="http-query", name="x", function="run",
                       route=RouteContext(path=wanted, methods=["GET"], handler="run"))
        assert ADAPTER.resolve_route(app, d).path == "/two/<int:n>/", wanted


def test_resolve_falls_back_to_entry_route_and_returns_none_without_match(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "shop/views.py", "VULN:ping", kind="http-query", name="host")
    d.sink.location = Location(file="elsewhere/other.py", line=3)
    d.file_path, d.line_number = "elsewhere/other.py", 3
    assert ADAPTER.resolve_route(app, d) is None
    d.entry.route = RouteContext(path="/shop/ping/", methods=["GET"], handler="ping")
    assert ADAPTER.resolve_route(app, d).path == "/shop/ping/"
    d.entry.route = RouteContext(path="/nowhere/", handler="nothing")
    assert ADAPTER.resolve_route(app, d) is None
    empty = AppModel(framework="django", project_root=str(root), app_dir=".", routes=[], launch=app.launch)
    assert ADAPTER.resolve_route(empty, d) is None


def test_resolve_with_scan_root_prefixed_paths(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "shop/views.py", "VULN:ping", kind="http-query", name="host", function="ping")
    d.file_path = "scan_root/cmd_basic/shop/views.py"
    d.sink.location = Location(file=d.file_path, line=d.line_number)
    assert ADAPTER.resolve_route(app, d).path == "/shop/ping/"      # tolerant suffix path matching


# --------------------------------------------------------------------------------------------
# descriptors from the real scanner
# --------------------------------------------------------------------------------------------

def scan_descriptors(root: Path) -> List[FindingDescriptor]:
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules
    from pyspector.findings import enrich

    files = []
    for p in sorted(root.rglob("*.py")):
        code = p.read_text()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files.append({"file_path": str(p.relative_to(root)), "content": code, "ast_json": ast_json})
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
    return [d for i, d in zip(issues, enrich.descriptors_from_issues(issues, str(root)))
            if d.classification == "causal" and getattr(i, "semantic_json", None) is not None]


@pytest.mark.parametrize("name,expected", [
    # the scanner also flags the shlex.quote route and, since the request-source model, the path-variable /
    # header / body reads of the same fixture
    ("cmd_basic", {"/shop/ping/", "/shop/run/", "/shop/safe/", "/shop/lookup/<path:name>/", "/shop/trace/", "/shop/scan/"}),
    ("cmd_single_file", {"/ping/", "/safe/"}),
])
def test_real_scanner_descriptors_resolve_and_build_requests(tmp_path: Path, name: str, expected):
    root = fixture(tmp_path, name)
    descriptors = scan_descriptors(root)
    if not descriptors:
        pytest.skip("Issue.semantic_json is not populated by this build of the Rust core")
    app = discover(root)
    resolved = set()
    for d in descriptors:
        r = ADAPTER.resolve_route(app, d)
        assert r is not None, d.file_path
        resolved.add(r.path)
        variants = ADAPTER.variants(app, r, d)
        assert variants and variants[0] == {"http-query": "query", "http-form": "form", "http-path": "path",
                                           "http-header": "header", "http-body": "json"}[d.source.kind]
        spec = ADAPTER.build_request(app, r, d, "VALUE", variants[0])
        if "<" in r.path or "{" in r.path:
            assert spec.path != r.path          # the path parameter was substituted
        else:
            assert spec.path == r.path
        assert "VALUE" in json.dumps(spec.to_dict())
    assert resolved == expected


def test_real_scanner_package_descriptor_resolves_through_include_prefixes(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    descriptors = scan_descriptors(root)
    if not descriptors:
        pytest.skip("Issue.semantic_json is not populated by this build of the Rust core")
    app = discover(root)
    paths = {ADAPTER.resolve_route(app, d).path for d in descriptors}
    assert "/accounts/admin-tool/" in paths


# --------------------------------------------------------------------------------------------
# variants
# --------------------------------------------------------------------------------------------

def test_variants_follow_source_kind_and_route_capabilities(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    ping = route_for(app, "/shop/ping/")
    run = route_for(app, "/shop/run/")
    scan = route_for(app, "/shop/scan/")
    lookup = route_for(app, "/shop/lookup/<path:name>/")

    def d(kind: Optional[str], name: str) -> FindingDescriptor:
        return descriptor(root, "shop/views.py", "VULN:ping", kind=kind, name=name)

    assert ADAPTER.variants(app, ping, d("http-query", "host")) == ["query"]
    assert ADAPTER.variants(app, ping, d("http-form", "host")) == ["query"]            # GET-only: no body variant, the
                                                                                       # handler reads host from the query
    assert ADAPTER.variants(app, run, d("http-form", "host")) == ["form"]
    assert ADAPTER.variants(app, scan, d("http-json", "host")) == ["json"]
    assert ADAPTER.variants(app, scan, d("http-body", "host")) == ["json"]
    assert ADAPTER.variants(app, lookup, d("http-path", "name")) == ["path"]
    assert ADAPTER.variants(app, ping, d("http-header", "X-Trace-Target")) == ["header"]
    assert ADAPTER.variants(app, ping, d("http-cookie", "sid")) == ["cookie"]
    assert ADAPTER.variants(app, run, d("http-any", "host")) == ["query", "form"]
    assert ADAPTER.variants(app, scan, d("http-any", "host")) == ["query", "form", "json"]     # + where it is read
    assert ADAPTER.variants(app, ping, d(None, "host")) == ["query"]                    # fallback: the query string
    assert ADAPTER.variants(app, run, d(None, "host")) == ["query", "form"]             # + the body kind of the route


def test_variants_for_drf_request_data_accept_json_and_form(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    action = route_for(app, "/api/v1/tools/<pk>/run/")
    d = descriptor(root, "api/views.py", "VULN:viewset-action", kind="http-json", name="host")
    assert ADAPTER.variants(app, action, d) == ["json", "form"]
    d = descriptor(root, "api/views.py", "VULN:viewset-action", kind="http-any", name="host")
    assert ADAPTER.variants(app, action, d) == ["json", "form", "query"]
    exec_post = route_for(app, "/accounts/tools/<int:pk>/exec/", "POST")
    d = descriptor(root, "accounts/views.py", "VULN:formview-hook", kind="http-form", name="host")
    assert ADAPTER.variants(app, exec_post, d) == ["form"]


def test_path_variant_needs_a_text_converter(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    d = descriptor(root, "api/views.py", "VULN:api-view-path", kind="http-path", name="token")
    assert ADAPTER.variants(app, route_for(app, "/api/v1/echo/<path:token>/"), d) == ["path"]
    d = descriptor(root, "api/views.py", "VULN:api-view-path", kind="http-path", name=None)
    assert ADAPTER.variants(app, route_for(app, "/api/v1/echo/<path:token>/"), d) == ["path"]
    pk_route = route_for(app, "/accounts/tools/<int:pk>/exec/", "GET")
    d = descriptor(root, "accounts/views.py", "VULN:formview-hook", kind="http-path", name="pk")
    assert ADAPTER.variants(app, pk_route, d) == []                                      # an int converter cannot carry text
    d = descriptor(root, "accounts/views.py", "VULN:formview-hook", kind="http-path", name=None)
    assert ADAPTER.variants(app, route_for(app, "/accounts/tools/<int:pk>/exec/", "POST"), d) == []


# --------------------------------------------------------------------------------------------
# build_request: every variant
# --------------------------------------------------------------------------------------------

def test_build_query_form_json_path_header(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "shop/views.py", "VULN:ping", kind="http-query", name="host")
    spec = ADAPTER.build_request(app, route_for(app, "/shop/ping/"), d, "a b;c", "query")
    assert (spec.method, spec.path, spec.query, spec.encoding) == ("GET", "/shop/ping/", {"host": ["a b;c"]}, "query")
    assert spec.json is None and spec.form is None and spec.body is None

    spec = ADAPTER.build_request(app, route_for(app, "/shop/run/"), d, "x;y", "form")
    assert spec.method == "POST" and spec.path == "/shop/run/" and spec.encoding == "form"
    assert spec.form == {"host": ["x;y"], "count": ["1"]}                  # required int sibling filled
    assert spec.headers["Content-Type"] == "application/x-www-form-urlencoded"

    spec = ADAPTER.build_request(app, route_for(app, "/shop/scan/"), d, "x;y", "json")
    assert spec.method == "POST" and spec.encoding == "json"
    assert spec.json == {"mode": "scan", "host": "x;y"}                    # allowlisted sibling literal "scan"
    assert spec.headers["Content-Type"] == "application/json"

    d = descriptor(root, "shop/views.py", "VULN:lookup", kind="http-path", name="name")
    spec = ADAPTER.build_request(app, route_for(app, "/shop/lookup/<path:name>/"), d, "a/b c;d", "path")
    assert spec.method == "GET" and spec.path == "/shop/lookup/a/b%20c%3Bd/" and spec.encoding == "path"

    d = descriptor(root, "shop/views.py", "VULN:header", kind="http-header", name="X-Trace-Target")
    spec = ADAPTER.build_request(app, route_for(app, "/shop/trace/"), d, "v;w", "header")
    assert spec.headers == {"X-Trace-Target": "v;w"} and spec.encoding == "header" and spec.query == {}


def test_build_cookie_multipart_body_and_nested_json(tmp_path: Path):
    root = tmp_path / "shapes"
    root.mkdir()
    write(root, "requirements.txt", "django\n")
    write(root, "manage.py", "import django\n")
    write(root, "proj/__init__.py", "")
    write(root, "proj/settings.py", 'INSTALLED_APPS = []\nROOT_URLCONF = "proj.urls"\n')
    write(root, "proj/urls.py", '''
        from django.urls import path
        from . import views
        urlpatterns = [path("c/", views.cookie), path("u/", views.upload), path("r/", views.raw),
                       path("n/", views.nested), path("p/<int:year>/<str:slug>/", views.mixed)]
    ''')
    write(root, "proj/views.py", '''
        import json, os

        def cookie(request):
            os.system("echo " + request.COOKIES["sid"])

        def upload(request):
            title = request.POST["title"]
            f = request.FILES["doc"]
            os.system("echo " + f.name)

        def raw(request):
            os.system("echo " + request.body.decode())

        def nested(request):
            data = json.loads(request.body)
            os.system("echo " + data["user"]["name"])
            data["user"]["age"]

        def mixed(request, year, slug):
            os.system("echo " + slug + request.GET.get("q", ""))
    ''')
    app = discover(root)
    d = descriptor(root, "proj/views.py", "request.COOKIES", kind="http-cookie", name="sid")
    spec = ADAPTER.build_request(app, route_for(app, "/c/"), d, "v", "cookie")
    assert spec.cookies == {"sid": "v"} and spec.encoding == "cookie" and spec.method == "GET"

    d = descriptor(root, "proj/views.py", "f.name", kind="http-file", name="doc", expression="request.FILES['doc'].name")
    d.sink.argument = ArgumentInfo(index=0, expression='"echo " + f.name')
    spec = ADAPTER.build_request(app, route_for(app, "/u/"), d, "evil;name", "multipart")
    assert spec.method == "POST" and spec.encoding == "multipart"
    assert spec.files == {"doc": {"filename": "evil;name", "content": "sample", "content_type": "text/plain"}}
    assert spec.form == {"title": ["sample"]}                                # form sibling alongside the file
    d = descriptor(root, "proj/views.py", "f.name", kind="http-file", name="doc")
    spec = ADAPTER.build_request(app, route_for(app, "/u/"), d, "payload", "multipart")
    assert spec.files == {"doc": {"filename": "sample.txt", "content": "payload", "content_type": "text/plain"}}

    d = descriptor(root, "proj/views.py", "request.body.decode", kind="http-body", name=None)
    spec = ADAPTER.build_request(app, route_for(app, "/r/"), d, "raw;text", "body")
    assert spec.method == "POST" and spec.body == "raw;text" and spec.headers["Content-Type"] == "text/plain"

    d = descriptor(root, "proj/views.py", 'data["user"]["name"]', kind="http-json", name="name")
    spec = ADAPTER.build_request(app, route_for(app, "/n/"), d, "nm;x", "json")
    assert spec.json == {"user": {"name": "nm;x", "age": 1}}                 # nested key + required sibling

    d = descriptor(root, "proj/views.py", "slug", kind="http-path", name="slug")
    spec = ADAPTER.build_request(app, route_for(app, "/p/<int:year>/<str:slug>/"), d, "s;lug", "path")
    assert spec.path == "/p/1/s%3Blug/"                                       # int sibling filled, tainted encoded
    d = descriptor(root, "proj/views.py", "slug", kind="http-query", name="q")
    spec = ADAPTER.build_request(app, route_for(app, "/p/<int:year>/<str:slug>/"), d, "v", "query")
    assert spec.path == "/p/1/sample/" and spec.query == {"q": ["v"]}


def test_build_drf_and_form_requests_use_schema_valid_siblings(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    d = descriptor(root, "api/views.py", "VULN:viewset-action", kind="http-json", name="host")
    spec = ADAPTER.build_request(app, route_for(app, "/api/v1/tools/<pk>/run/"), d, "h;x", "json")
    assert spec.method == "POST" and spec.path == "/api/v1/tools/1/run/"
    assert spec.json == {"host": "h;x", "count": 1, "level": "fast", "contact": "user@example.com"}   # optional label omitted
    spec = ADAPTER.build_request(app, route_for(app, "/api/v1/tools/<pk>/run/"), d, "h;x", "form")
    assert spec.form == {"host": ["h;x"], "count": ["1"], "level": ["fast"], "contact": ["user@example.com"]}

    d = descriptor(root, "accounts/views.py", "VULN:formview-hook", kind="http-form", name="host")
    spec = ADAPTER.build_request(app, route_for(app, "/accounts/tools/<int:pk>/exec/", "POST"), d, "h;x", "form")
    assert spec.path == "/accounts/tools/1/exec/" and spec.method == "POST"
    assert spec.form == {"host": ["h;x"], "mode": ["fast"], "contact": ["user@example.com"]}

    d = descriptor(root, "api/views.py", "VULN:model-viewset-hook", kind="http-json", name="command")
    spec = ADAPTER.build_request(app, route_for(app, "/api/v1/jobs/", "POST"), d, "c;x", "json")
    assert spec.json == {"command": "c;x"} and spec.path == "/api/v1/jobs/"          # optional priority omitted

    d = descriptor(root, "api/views.py", "VULN:apiview-post", kind="http-json", name="host")
    spec = ADAPTER.build_request(app, route_for(app, "/api/v1/scan/", "POST"), d, "h;x", "json")
    assert spec.json == {"host": "h;x"} and spec.method == "POST"


def test_build_re_path_samples_and_tainted_regex_group(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    legacy = route_for(app, "/legacy/(?P<code>[a-z]{3})/run/")
    d = descriptor(root, "accounts/views.py", "VULN:legacy-re-path", kind="http-query", name="target")
    spec = ADAPTER.build_request(app, legacy, d, "t;x", "query")
    assert spec.path == "/legacy/aaa/run/" and spec.query == {"target": ["t;x"]}      # a sample that matches the regex
    d = descriptor(root, "accounts/views.py", "VULN:legacy-re-path", kind="http-path", name="code")
    spec = ADAPTER.build_request(app, legacy, d, "abc", "path")
    assert spec.path == "/legacy/abc/run/" and spec.query == {"target": ["sample"]}


def test_descriptor_required_inputs_are_added_as_siblings(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "shop/views.py", "VULN:ping", kind="http-query", name="host", required_inputs=[
        InputSpec(name="token", location="query", required=True, role="sibling"),
        InputSpec(name="host", location="query", required=True, role="tainted")])
    spec = ADAPTER.build_request(app, route_for(app, "/shop/ping/"), d, "v", "query")
    assert spec.query == {"host": ["v"], "token": ["sample"]}


def test_build_request_is_deterministic_and_validates_variant(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    d = descriptor(root, "api/views.py", "VULN:viewset-action", kind="http-json", name="host")
    r = route_for(app, "/api/v1/tools/<pk>/run/")
    a = ADAPTER.build_request(app, r, d, "v", "json")
    b = ADAPTER.build_request(app, r, d, "v", "json")
    assert a == b and a is not b
    with pytest.raises(ValueError):
        ADAPTER.build_request(app, r, d, "v", "graphql")
    before = json.dumps(r.to_dict(), sort_keys=True)
    ADAPTER.build_request(app, route_for(app, "/legacy/(?P<code>[a-z]{3})/run/"), d, "v", "query")
    assert json.dumps(r.to_dict(), sort_keys=True) == before                # the discovered model is never mutated


def test_tainted_name_is_taken_from_source_expression_or_inputs(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "shop/views.py", "VULN:ping", kind="http-query", name=None,
                   expression="request.GET.get('host')")
    spec = ADAPTER.build_request(app, route_for(app, "/shop/ping/"), d, "v", "query")
    assert spec.query == {"host": ["v"]}
    d = descriptor(root, "shop/views.py", "VULN:ping", kind=None, required_inputs=[
        InputSpec(name="host", location="query", role="tainted")])
    spec = ADAPTER.build_request(app, route_for(app, "/shop/ping/"), d, "v", "query")
    assert spec.query == {"host": ["v"]}
    d = descriptor(root, "shop/views.py", "VULN:ping", kind=None)
    spec = ADAPTER.build_request(app, route_for(app, "/shop/ping/"), d, "v", "query")
    assert spec.query == {"host": ["v"]}                                       # first query input of the route


def test_resolve_generic_view_hooks_and_inherited_methods(tmp_path: Path):
    root = tmp_path / "generic"
    root.mkdir()
    write(root, "requirements.txt", "django\n")
    write(root, "manage.py", "import django\n")
    write(root, "proj/__init__.py", "")
    write(root, "proj/settings.py", 'INSTALLED_APPS = []\nROOT_URLCONF = "proj.urls"\n')
    write(root, "proj/urls.py", '''
        from django.urls import path
        from . import views
        urlpatterns = [path("t/", views.Page.as_view()), path("l/", views.Items.as_view()), path("c/", views.Child.as_view())]
    ''')
    write(root, "proj/views.py", '''
        import os
        from django.views import View
        from django.views.generic import ListView, TemplateView

        class Page(TemplateView):
            def get_context_data(self, **kwargs):
                os.system("echo " + self.request.GET["q"])
                return {}

        class Items(ListView):
            def get_queryset(self):
                os.system("echo " + self.request.GET["term"])
                return []

        class Base(View):
            def post(self, request):
                os.system("echo " + request.POST["x"])

        class Child(Base):
            pass
    ''')
    app = discover(root)
    r = ADAPTER.resolve_route(app, descriptor(root, "proj/views.py", "GET[\"q\"]", kind="http-query", name="q",
                                              function="Page.get_context_data"))
    assert (r.path, r.methods, r.handler_qualname) == ("/t/", ["GET"], "Page.get")
    assert r.extras["implied"] is True
    spec = ADAPTER.build_request(app, r, descriptor(root, "proj/views.py", "GET[\"q\"]", kind="http-query", name="q"),
                                 "v", "query")
    assert spec.method == "GET" and spec.path == "/t/" and spec.query == {"q": ["v"]}
    r = ADAPTER.resolve_route(app, descriptor(root, "proj/views.py", "GET[\"term\"]", kind="http-query", name="term"))
    assert (r.path, r.handler_qualname) == ("/l/", "Items.get")
    r = ADAPTER.resolve_route(app, descriptor(root, "proj/views.py", "POST[\"x\"]", kind="http-form", name="x",
                                              function="Base.post"))
    assert (r.path, r.methods, r.handler_qualname) == ("/c/", ["POST"], "Base.post")       # inherited from a project base
