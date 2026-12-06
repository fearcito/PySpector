"""aiohttp adapter: resolve_route, variants and build_request (exact request construction)."""
from __future__ import annotations

import shutil
import textwrap
from pathlib import Path
from typing import List, Optional

import pytest

from pyspector.findings.model import (
    AuthContext, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters.aiohttp import ADAPTER
from pyspector.verify.adapters.base import AppModel, RouteSpec

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "aiohttp"


def fixture(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def discover(root: Path) -> AppModel:
    return ADAPTER.discover(root, ADAPTER.detect_all(root)[0])


def write_project(root: Path, source: str) -> AppModel:
    root.mkdir(parents=True, exist_ok=True)
    (root / "requirements.txt").write_text("aiohttp\n")
    (root / "app.py").write_text(textwrap.dedent(source).lstrip("\n"))
    return discover(root)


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
        sink=SinkInfo(call=call, location=Location(file=rel, line=line), function=function),
        file_path=rel, line_number=line,
        source=SourceInfo(expression=expression, kind=kind, name=name) if kind else None,
        entry=EntryContext(framework="aiohttp", route=route, authentication=AuthContext()),
        required_inputs=required_inputs or [])


def route_for(app: AppModel, path: str, method: Optional[str] = None) -> RouteSpec:
    for r in app.routes:
        if r.path == path and (method is None or method in r.methods):
            return r
    raise AssertionError("route %s not found" % path)


def d_any(kind: Optional[str], name: Optional[str] = None, **kw) -> FindingDescriptor:
    """A descriptor whose sink location is irrelevant (variants / build_request only look at the source)."""
    return FindingDescriptor(
        finding_id="pys1-0000000000000000", fingerprint="fp", rule_id="R1", family="command-injection",
        sink_family="os-system", classification="causal",
        sink=SinkInfo(call="os.system", location=Location(file="app.py", line=1)), file_path="app.py", line_number=1,
        source=SourceInfo(expression=kw.pop("expression", ""), kind=kind, name=name) if kind else None,
        entry=EntryContext(framework="aiohttp"), required_inputs=kw.pop("required_inputs", []))


# --------------------------------------------------------------------------------------------
# resolve_route
# --------------------------------------------------------------------------------------------

def test_resolve_by_file_line_containment(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="host", function="ping")
    route = ADAPTER.resolve_route(app, d)
    assert route is not None and (route.path, route.handler) == ("/ping", "ping")


def test_resolve_routetable_json_form_path_and_class_view(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)

    def resolve(snippet: str, function: str, call: str = "os.system", kind: str = "http-query", name: str = "x"):
        return ADAPTER.resolve_route(app, descriptor(root, "app.py", snippet, kind=kind, name=name,
                                                     function=function, call=call))

    assert resolve('os.system("echo convert', "convert").path == "/api/convert"
    assert resolve("create_subprocess_shell", "create_job", call="asyncio.create_subprocess_shell").path == "/api/jobs"
    assert resolve('subprocess.call("echo showing', "show_file", call="subprocess.call").path == "/files/{name}"
    assert resolve('subprocess.call("echo order', "show_order", call="subprocess.call").path == "/orders/{order_id:\\d+}"
    get = resolve('os.system("echo tasks', "TaskView.get")
    assert (get.path, get.methods, get.handler_qualname) == ("/tasks", ["GET"], "TaskView.get")
    post = resolve('os.system("echo create', "TaskView.post")
    assert (post.path, post.methods, post.handler_qualname) == ("/tasks", ["POST"], "TaskView.post")


def test_resolve_through_nested_subapps_and_class_server(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    d = descriptor(root, "shop/api/tools.py", "os.system", kind="http-query", name="host", function="ping")
    assert ADAPTER.resolve_route(app, d).path == "/api/v1/tools/ping"
    d = descriptor(root, "shop/api/routes.py", "os.system", kind="http-json", name="job", function="run_job")
    assert ADAPTER.resolve_route(app, d).path == "/api/v1/run"
    d = descriptor(root, "shop/admin.py", "subprocess.run", kind="http-form", name="cmd", function="exec_cmd",
                   call="subprocess.run")
    assert ADAPTER.resolve_route(app, d).path == "/admin/exec"
    root = fixture(tmp_path, "cmd_class_server")
    app = discover(root)
    d = descriptor(root, "server.py", "os.system", kind="http-query", name="host", function="Handlers.lookup")
    assert ADAPTER.resolve_route(app, d).path == "/lookup"
    d = descriptor(root, "views.py", "os.system", kind="http-form", name="target", function="RunView.post")
    r = ADAPTER.resolve_route(app, d)
    assert (r.path, r.methods) == ("/run", ["POST"])


def test_resolve_through_helper_function(tmp_path: Path):
    app = write_project(tmp_path, '''
        import os
        from aiohttp import web

        def helper_run(cmd):
            os.system("run " + cmd)

        async def standalone(request):
            helper_run(request.query["cmd"])
            return web.Response(text="x")

        app = web.Application()
        app.router.add_get("/standalone", standalone)
    ''')
    d = descriptor(tmp_path, "app.py", 'os.system("run', kind="http-query", name="cmd", function="helper_run")
    r = ADAPTER.resolve_route(app, d)
    assert r is not None and r.path == "/standalone"


def test_resolve_prefers_entry_route_among_multiple_registrations(tmp_path: Path):
    app = write_project(tmp_path, '''
        import os
        from aiohttp import web

        async def run(request):
            os.system(request.query["c"])
            return web.Response(text="x")

        def build():
            sub = web.Application()
            sub.router.add_get("/run", run)
            return sub

        app = web.Application()
        app.add_subapp("/one", build())
        app.add_subapp("/two", build())
    ''')
    assert sorted(r.path for r in app.routes) == ["/one/run", "/two/run"]
    d = descriptor(tmp_path, "app.py", "os.system", kind="http-query", name="c", function="run",
                   route=RouteContext(path="/two/run", methods=["GET"], handler="run"))
    assert ADAPTER.resolve_route(app, d).path == "/two/run"
    d = descriptor(tmp_path, "app.py", "os.system", kind="http-query", name="c", function="run",
                   route=RouteContext(path="/run", methods=["GET"], handler="run"))
    assert ADAPTER.resolve_route(app, d).path == "/one/run"      # suffix match, deterministic tie-break
    d = descriptor(tmp_path, "app.py", "os.system", kind="http-query", name="c", function="run")
    assert ADAPTER.resolve_route(app, d).path == "/one/run"


def test_resolve_entry_route_path_with_regex_converter(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-path", name="order_id", function="elsewhere",
                   route=RouteContext(path="/orders/{order_id}", methods=["GET"], handler="show_order"))
    d.file_path = "elsewhere.py"
    d.sink.location = Location(file="elsewhere.py", line=1)
    assert ADAPTER.resolve_route(app, d).path == "/orders/{order_id:\\d+}"


def test_resolve_tolerates_scan_root_prefix(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="host", function="ping")
    d.file_path = "scanned/cmd_basic/app.py"
    d.sink.location = Location(file="scanned/cmd_basic/app.py", line=d.sink.location.line)
    assert ADAPTER.resolve_route(app, d).path == "/ping"


def test_resolve_none_when_not_reachable(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="host", function="ping")
    d.file_path = "other.py"
    d.sink.location = Location(file="other.py", line=3)
    assert ADAPTER.resolve_route(app, d) is None
    empty = AppModel(framework="aiohttp", project_root=str(root), app_dir=".", routes=[], launch=app.launch)
    assert ADAPTER.resolve_route(empty, descriptor(root, "app.py", "os.system", kind="http-query")) is None
    d2 = descriptor(root, "app.py", "os.system", kind="http-query", name="host", function="ping")
    d2.sink.location = Location(file="app.py", line=9999)
    assert ADAPTER.resolve_route(app, d2) is None             # line outside every handler (module level)


def test_resolve_falls_back_to_entry_route_when_line_unknown(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="host", function="ping",
                   route=RouteContext(path="/ping", methods=["GET"], handler="ping"))
    d.file_path = "elsewhere.py"
    d.sink.location = Location(file="elsewhere.py", line=1)
    assert ADAPTER.resolve_route(app, d).path == "/ping"


def test_resolve_penalises_routes_of_other_application_objects(tmp_path: Path):
    app = write_project(tmp_path, '''
        import os
        from aiohttp import web

        async def run(request):
            os.system(request.query["c"])
            return web.Response(text="x")

        admin_app = web.Application()
        admin_app.router.add_get("/admin-run", run)
        app = web.Application()
        app.router.add_get("/run", run)

        if __name__ == "__main__":
            web.run_app(app)
    ''')
    assert app.entrypoint == "app:app"
    d = descriptor(tmp_path, "app.py", "os.system", kind="http-query", name="c", function="run")
    assert ADAPTER.resolve_route(app, d).path == "/run"          # the served application's route wins


# --------------------------------------------------------------------------------------------
# variants
# --------------------------------------------------------------------------------------------

def test_variants_by_source_kind(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    assert ADAPTER.variants(app, route_for(app, "/tasks", "GET"), d_any("http-query", "tag")) == ["query"]
    assert ADAPTER.variants(app, route_for(app, "/api/convert"), d_any("http-json", "name")) == ["json"]
    assert ADAPTER.variants(app, route_for(app, "/api/jobs"), d_any("http-form", "command")) == ["form"]
    assert ADAPTER.variants(app, route_for(app, "/files/{name}"), d_any("http-path", "name")) == ["path"]
    # a digits-only converter cannot carry text
    assert ADAPTER.variants(app, route_for(app, "/orders/{order_id:\\d+}"), d_any("http-path", "order_id")) == []


def test_variants_headers_cookies_files_and_raw(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    headers, form, multipart = route_for(app, "/headers"), route_for(app, "/form"), route_for(app, "/multipart")
    raw, query = route_for(app, "/raw"), route_for(app, "/query")
    assert ADAPTER.variants(app, headers, d_any("http-header", "X-Agent")) == ["header"]
    assert ADAPTER.variants(app, headers, d_any("http-cookie", "session")) == ["cookie"]
    assert ADAPTER.variants(app, query, d_any("http-query", "term")) == ["query"]
    assert ADAPTER.variants(app, route_for(app, "/json"), d_any("http-json", "name")) == ["json"]   # leaf of user/name
    assert ADAPTER.variants(app, form, d_any("http-file", "avatar")) == ["multipart"]
    assert ADAPTER.variants(app, form, d_any("http-form", "name")) == ["multipart", "form"]
    assert ADAPTER.variants(app, multipart, d_any("http-form", "title")) == ["multipart", "form"]
    assert ADAPTER.variants(app, raw, d_any("http-body")) == ["body"]
    assert ADAPTER.variants(app, query, d_any("http-any", "term")) == ["query"]    # GET: form is not offered


def test_variants_regex_path_parameters_use_a_text_probe(tmp_path: Path):
    app = write_project(tmp_path, '''
        from aiohttp import web

        async def h(request):
            return web.Response(text="x")

        app = web.Application()
        app.router.add_get(r"/word/{w:[a-z]+}", h)
        app.router.add_get(r"/any/{rest:.+}", h)
        app.router.add_get(r"/num/{n:\\d+}", h)
        app.router.add_get(r"/plain/{p}", h)
    ''')
    for path, expected in (("/word/{w:[a-z]+}", []), ("/any/{rest:.+}", ["path"]), ("/num/{n:\\d+}", []),
                           ("/plain/{p}", ["path"])):
        route = route_for(app, path)
        name = route.params[0].name
        assert ADAPTER.variants(app, route, d_any("http-path", name)) == expected, path


def test_variants_filter_body_encodings_on_get_routes(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    ping = route_for(app, "/ping")
    assert ADAPTER.variants(app, ping, d_any("http-json", "host")) == ["query"]
    assert ADAPTER.variants(app, ping, d_any("http-form", "host")) == ["query"]
    assert ADAPTER.variants(app, ping, d_any("http-json", "not_read_anywhere")) == []


def test_variants_adds_alternative_locations_for_same_name(tmp_path: Path):
    app = write_project(tmp_path, '''
        import os
        from aiohttp import web

        async def both(request):
            data = await request.post()
            value = request.query.get("v") or data.get("v")
            os.system("echo " + value)
            return web.Response(text="x")

        app = web.Application()
        app.router.add_route("*", "/both", both)
    ''')
    route = app.routes[0]
    got = ADAPTER.variants(app, route, d_any("http-query", "v"))
    assert got == ["query", "form"]
    assert ADAPTER.variants(app, route, d_any(None))[0] == "query"


def test_variants_without_source_use_route_shape(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    assert ADAPTER.variants(app, route_for(app, "/api/convert"), d_any(None)) == ["query", "json"]
    assert ADAPTER.variants(app, route_for(app, "/api/jobs"), d_any(None)) == ["query", "form"]


# --------------------------------------------------------------------------------------------
# build_request
# --------------------------------------------------------------------------------------------

def test_build_request_query(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    spec = ADAPTER.build_request(app, route_for(app, "/ping"), d_any("http-query", "host"), "a;touch x", "query")
    assert (spec.method, spec.path, spec.encoding) == ("GET", "/ping", "query")
    assert spec.query == {"host": ["a;touch x"]}
    assert spec.json is None and spec.form is None and spec.body is None and spec.files is None
    assert spec.cookies == {} and spec.headers == {}
    assert "host=a%3Btouch+x" in spec.curl("http://h:1")


def test_build_request_json_skips_defaulted_siblings(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    spec = ADAPTER.build_request(app, route_for(app, "/api/convert"), d_any("http-json", "name"), "V", "json")
    assert (spec.method, spec.path, spec.encoding) == ("POST", "/api/convert", "json")
    assert spec.json == {"name": "V"}                      # ``format`` has a default and is omitted
    assert spec.headers["Content-Type"] == "application/json" and spec.form is None and spec.query == {}


def test_build_request_form_sends_allow_listed_required_sibling(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    spec = ADAPTER.build_request(app, route_for(app, "/api/jobs"), d_any("http-form", "command"), "V", "form")
    assert (spec.method, spec.path, spec.encoding) == ("POST", "/api/jobs", "form")
    assert spec.form == {"queue": ["default"], "command": ["V"]}      # queue passes the handler's own allow-list
    assert spec.headers["Content-Type"] == "application/x-www-form-urlencoded"


def test_allow_listed_sibling_is_sent_even_with_a_failing_default(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    spec = ADAPTER.build_request(app, route_for(app, "/choices"), d_any("http-query", "target"), "V", "query")
    assert spec.query == {"kind": ["scan"], "target": ["V"]}           # ``kind`` defaults to "" which the guard rejects


def test_build_request_class_view_methods(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    get = ADAPTER.build_request(app, route_for(app, "/tasks", "GET"), d_any("http-query", "tag"), "V", "query")
    assert (get.method, get.path, get.query) == ("GET", "/tasks", {"tag": ["V"]})
    post = ADAPTER.build_request(app, route_for(app, "/tasks", "POST"), d_any("http-json", "title"), "V", "json")
    assert (post.method, post.path, post.json) == ("POST", "/tasks", {"title": "V"})


def test_build_request_nested_json_and_typed_siblings(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    route = route_for(app, "/json")
    spec = ADAPTER.build_request(app, route, d_any("http-json", "name"), "V", "json")
    assert spec.json == {"user": {"name": "V"}, "address": {"city": "sample"}}
    spec = ADAPTER.build_request(app, route, d_any("http-json", "user/name"), "W", "json")
    assert spec.json == {"user": {"name": "W"}, "address": {"city": "sample"}}
    raw_json = ADAPTER.build_request(app, route_for(app, "/raw_json"), d_any("http-json", "cmd"), "V", "json")
    assert raw_json.json == {"cmd": "V"}


def test_build_request_path_substitution_is_url_encoded(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    spec = ADAPTER.build_request(app, route_for(app, "/files/{name}"), d_any("http-path", "name"), "a b;c/d", "path")
    assert (spec.method, spec.path, spec.encoding) == ("GET", "/files/a%20b%3Bc%2Fd", "path")
    assert spec.query == {} and spec.json is None
    # a digits-only regex converter gets a benign number when another input carries the payload
    spec2 = ADAPTER.build_request(app, route_for(app, "/orders/{order_id:\\d+}"), d_any("http-query", "q"), "V", "query")
    assert spec2.path == "/orders/1" and spec2.query == {"q": ["V"]}
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    items = route_for(app, "/items/{item_id}/{slug:[a-z-]+}")
    spec3 = ADAPTER.build_request(app, items, d_any("http-path", "slug"), "x y", "path")
    assert spec3.path == "/items/1/x%20y"
    spec4 = ADAPTER.build_request(app, items, d_any("http-path", "item_id"), "x", "path")
    assert spec4.path == "/items/x/sample"                      # untouched sibling: a benign value for its regex


def test_build_request_header_cookie_and_siblings(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    headers = route_for(app, "/headers")
    spec = ADAPTER.build_request(app, headers, d_any("http-header", "X-Agent"), "tok;en", "header")
    assert spec.method == "GET" and spec.path == "/headers" and spec.encoding == "header"
    assert spec.headers == {"X-Api-Key": "sample", "X-Agent": "tok;en"}
    assert spec.cookies == {"session": "sample", "theme": "sample"}
    spec2 = ADAPTER.build_request(app, headers, d_any("http-cookie", "session"), "c;v", "cookie")
    assert spec2.cookies == {"theme": "sample", "session": "c;v"} and spec2.encoding == "cookie"
    assert spec2.headers == {"X-Api-Key": "sample"}
    spec3 = ADAPTER.build_request(app, route_for(app, "/query"), d_any("http-query", "term"), "needle", "query")
    assert spec3.query == {"mode": ["json"], "token": ["sample"], "term": ["needle"]}


def test_build_request_multipart_and_file(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    multipart = route_for(app, "/multipart")
    spec = ADAPTER.build_request(app, multipart, d_any("http-form", "title"), "T;x", "multipart")
    assert (spec.method, spec.path, spec.encoding) == ("POST", "/multipart", "multipart")
    assert spec.form == {"title": ["T;x"]}
    assert spec.files == {"document": {"filename": "sample.txt", "content": "sample", "content_type": "text/plain"}}
    d_file = d_any("http-file", "document", expression="part.filename")
    spec2 = ADAPTER.build_request(app, multipart, d_file, "../../etc/x", "multipart")
    assert spec2.files["document"]["filename"] == "../../etc/x" and spec2.form == {"title": ["sample"]}
    form = route_for(app, "/form")
    d_content = d_any("http-file", "avatar", expression="upload.file.read()")
    spec3 = ADAPTER.build_request(app, form, d_content, "PAYLOAD", "multipart")
    assert spec3.files["avatar"]["content"] == "PAYLOAD" and spec3.files["avatar"]["filename"] == "sample.txt"
    assert spec3.form == {"name": ["sample"]}
    spec4 = ADAPTER.build_request(app, form, d_any("http-form", "name"), "N", "form")
    assert spec4.form == {"name": ["N"]} and "avatar" in (spec4.files or {})     # a file sibling forces multipart


def test_build_request_raw_body(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    spec = ADAPTER.build_request(app, route_for(app, "/raw"), d_any("http-body"), "RAWDATA", "body")
    assert (spec.method, spec.body, spec.encoding) == ("POST", "RAWDATA", "body")
    assert spec.headers["Content-Type"] == "text/plain" and spec.json is None and spec.form is None


def test_build_request_view_with_required_header_sibling(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    spec = ADAPTER.build_request(app, route_for(app, "/view"), d_any("http-query", "value"), "V", "query")
    assert spec.query == {"value": ["V"]} and spec.headers == {"X-View": "sample"}


def test_build_request_any_method_route_prefers_body_post_and_get_for_query(tmp_path: Path):
    root = fixture(tmp_path, "register_shapes")
    app = discover(root)
    any_route = route_for(app, "/any")
    assert ADAPTER.build_request(app, any_route, d_any("http-query", "x"), "V", "query").method == "GET"
    assert ADAPTER.build_request(app, any_route, d_any("http-form", "x"), "V", "form").method == "POST"
    assert ADAPTER.build_request(app, any_route, d_any("http-json", "x"), "V", "json").method == "POST"
    assert ADAPTER.variants(app, any_route, d_any("http-json", "x")) == ["json"]


def test_build_request_uses_descriptor_required_inputs_not_seen_statically(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    extra = [InputSpec(name="api_key", location="header", required=True, role="sibling"),
             InputSpec(name="host", location="query", role="tainted")]
    d = d_any("http-query", "host", required_inputs=extra)
    spec = ADAPTER.build_request(app, route_for(app, "/ping"), d, "V", "query")
    assert spec.query == {"host": ["V"]} and spec.headers == {"api_key": "sample"}


def test_build_request_name_from_expression_and_fallbacks(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = d_any("http-query", None, expression="request.query.get('host')")
    spec = ADAPTER.build_request(app, route_for(app, "/ping"), d, "V", "query")
    assert spec.query == {"host": ["V"]}
    d2 = d_any("http-query", None, expression="request.query")
    spec2 = ADAPTER.build_request(app, route_for(app, "/ping"), d2, "V", "query")
    assert spec2.query == {"host": ["V"]}                              # the only query input of the route
    d3 = d_any("http-query", None, expression="request.query.getone('host')")
    assert ADAPTER.build_request(app, route_for(app, "/ping"), d3, "V", "query").query == {"host": ["V"]}
    with pytest.raises(ValueError):
        ADAPTER.build_request(app, route_for(app, "/ping"), d, "V", "teleport")


def test_build_request_is_deterministic_and_does_not_mutate_route(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    route = route_for(app, "/choices")
    before = route.to_dict()
    d = d_any("http-query", "target")
    a = ADAPTER.build_request(app, route, d, "V", "query")
    b = ADAPTER.build_request(app, route, d, "V", "query")
    assert a.to_dict() == b.to_dict()
    assert route.to_dict() == before                      # the allow-list promotion works on copies


def test_requests_round_trip_through_request_spec(tmp_path: Path):
    from pyspector.verify.models import RequestSpec

    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    spec = ADAPTER.build_request(app, route_for(app, "/api/convert"), d_any("http-json", "name"), "V", "json")
    assert RequestSpec.from_dict(spec.to_dict()).to_dict() == spec.to_dict()
