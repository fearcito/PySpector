"""Flask adapter: resolve_route, variants and build_request (exact request construction)."""
from __future__ import annotations

import shutil
import textwrap
from pathlib import Path
from typing import List, Optional

import pytest

from pyspector.findings.model import (
    AuthContext, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters.base import AppModel, RouteSpec
from pyspector.verify.adapters.flask import ADAPTER

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


def fixture(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def discover(root: Path) -> AppModel:
    return ADAPTER.discover(root, ADAPTER.detect_all(root)[0])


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
        entry=EntryContext(framework="flask", route=route, authentication=AuthContext()),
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
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="host", function="ping")
    route = ADAPTER.resolve_route(app, d)
    assert route is not None and (route.path, route.handler) == ("/ping", "ping")


def test_resolve_through_blueprint_prefixes(tmp_path: Path):
    root = fixture(tmp_path, "cmd_blueprint")
    app = discover(root)
    d1 = descriptor(root, "blueprints/tools.py", 'os.system("tool', kind="http-form", name="name", function="run_tool")
    assert ADAPTER.resolve_route(app, d1).path == "/api/exec"
    d2 = descriptor(root, "blueprints/audit.py", "subprocess.call", kind="http-query", name="host", function="trace",
                    call="subprocess.call")
    assert ADAPTER.resolve_route(app, d2).path == "/admin/audit/trace"


def test_resolve_factory_json_path_and_methodview(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    app = discover(root)
    d = descriptor(root, "shop/routes.py", "os.system", kind="http-query", name="file", function="convert")
    assert ADAPTER.resolve_route(app, d).path == "/convert"
    root = fixture(tmp_path, "cmd_json_body")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-json", name="target", function="create_job")
    assert ADAPTER.resolve_route(app, d).path == "/api/jobs"
    root = fixture(tmp_path, "cmd_path_param")
    app = discover(root)
    d = descriptor(root, "app.py", 'os.system("ping', kind="http-path", name="host", function="ping_user")
    assert ADAPTER.resolve_route(app, d).path == "/user/<int:uid>/ping/<host>"
    d = descriptor(root, "app.py", 'os.system("tar', kind="http-path", name="name", function="archive")
    assert ADAPTER.resolve_route(app, d).path == "/archive/<path:name>"
    root = fixture(tmp_path, "cmd_methodview")
    app = discover(root)
    d = descriptor(root, "app.py", 'os.system("run-job', kind="http-json", name="name", function="JobAPI.post")
    r = ADAPTER.resolve_route(app, d)
    assert (r.path, r.methods, r.handler_qualname) == ("/jobs", ["POST"], "JobAPI.post")
    d = descriptor(root, "app.py", 'os.system("ping', kind="http-any", name="host", function="PingView.dispatch_request")
    assert ADAPTER.resolve_route(app, d).path == "/ping"


def test_resolve_through_helper_function(tmp_path: Path):
    root = fixture(tmp_path, "register_shapes")
    app = discover(root)
    d = descriptor(root, "app.py", 'os.system("run', kind="http-query", name="cmd", function="helper_run")
    r = ADAPTER.resolve_route(app, d)
    assert r is not None and r.path == "/standalone"          # sink lives in helper_run, called by the handler


def test_resolve_prefers_entry_route_among_multiple_registrations(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("flask\n")
    (tmp_path / "app.py").write_text(textwrap.dedent('''
        import os
        from flask import Blueprint, Flask, request

        app = Flask(__name__)
        bp = Blueprint("bp", __name__)


        @bp.route("/run")
        def run():
            os.system(request.args["c"])
            return "x"


        app.register_blueprint(bp, url_prefix="/one")
        app.register_blueprint(bp, url_prefix="/two")
    '''))
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/one/run", "/two/run"]
    d = descriptor(tmp_path, "app.py", "os.system", kind="http-query", name="c", function="run",
                   route=RouteContext(path="/two/run", methods=["GET"], handler="run"))
    assert ADAPTER.resolve_route(app, d).path == "/two/run"
    d = descriptor(tmp_path, "app.py", "os.system", kind="http-query", name="c", function="run",
                   route=RouteContext(path="/run", methods=["GET"], handler="run"))
    assert ADAPTER.resolve_route(app, d).path == "/one/run"      # suffix match, deterministic tie-break
    d = descriptor(tmp_path, "app.py", "os.system", kind="http-query", name="c", function="run")
    assert ADAPTER.resolve_route(app, d).path == "/one/run"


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
    empty = AppModel(framework="flask", project_root=str(root), app_dir=".", routes=[], launch=app.launch)
    assert ADAPTER.resolve_route(empty, descriptor(root, "app.py", "os.system", kind="http-query")) is None
    d2 = descriptor(root, "app.py", "os.system", kind="http-query", name="host", function="ping")
    d2.file_path = "app.py"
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


# --------------------------------------------------------------------------------------------
# variants
# --------------------------------------------------------------------------------------------

def test_variants_by_source_kind(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    ping = route_for(app, "/ping")
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="host")
    assert ADAPTER.variants(app, ping, d) == ["query"]

    root = fixture(tmp_path, "cmd_blueprint")
    app = discover(root)
    exec_route = route_for(app, "/api/exec")
    d = descriptor(root, "blueprints/tools.py", "os.system", kind="http-form", name="name")
    assert ADAPTER.variants(app, exec_route, d) == ["form"]

    root = fixture(tmp_path, "cmd_json_body")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-json", name="target")
    assert ADAPTER.variants(app, app.routes[0], d) == ["json"]

    root = fixture(tmp_path, "cmd_path_param")
    app = discover(root)
    d = descriptor(root, "app.py", 'os.system("ping', kind="http-path", name="host")
    assert ADAPTER.variants(app, route_for(app, "/user/<int:uid>/ping/<host>"), d) == ["path"]
    d_int = descriptor(root, "app.py", 'os.system("ping', kind="http-path", name="uid")
    assert ADAPTER.variants(app, route_for(app, "/user/<int:uid>/ping/<host>"), d_int) == []      # an int cannot carry text


def test_variants_headers_cookies_files_values_and_raw(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    search, profile = route_for(app, "/api/search"), route_for(app, "/api/profile")
    upload, raw, mixed = route_for(app, "/api/upload"), route_for(app, "/api/raw"), route_for(app, "/api/mixed")

    def v(route, kind, name):
        return ADAPTER.variants(app, route, descriptor(root, "app.py", "os.system", kind=kind, name=name))

    assert v(search, "http-header", "X-Token") == ["header"]
    assert v(search, "http-cookie", "sid") == ["cookie"]
    assert v(search, "http-query", "q") == ["query"]
    assert v(profile, "http-json", "name") == ["json"]                  # nested key user/name found by its leaf
    assert v(upload, "http-file", "doc") == ["multipart"]
    assert v(upload, "http-form", "title") == ["multipart", "form"]
    assert v(raw, "http-body", None) == ["body"]
    assert v(mixed, "http-any", "who") == ["query", "form"]


def test_variants_filter_body_encodings_on_get_routes(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    ping = route_for(app, "/ping")
    d = descriptor(root, "app.py", "os.system", kind="http-json", name="host")
    # GET-only route: the JSON strategy is dropped, the location the handler really reads remains
    assert ADAPTER.variants(app, ping, d) == ["query"]
    d_form = descriptor(root, "app.py", "os.system", kind="http-form", name="host")
    assert ADAPTER.variants(app, ping, d_form) == ["query"]
    d_other = descriptor(root, "app.py", "os.system", kind="http-json", name="not_read_anywhere")
    assert ADAPTER.variants(app, ping, d_other) == []


def test_variants_adds_alternative_locations_for_same_name(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("flask\n")
    (tmp_path / "app.py").write_text(textwrap.dedent('''
        import os
        from flask import Flask, request

        app = Flask(__name__)


        @app.route("/both", methods=["GET", "POST"])
        def both():
            value = request.args.get("v") or request.form.get("v") or (request.get_json(silent=True) or {}).get("v")
            os.system("echo " + value)
            return "x"
    '''))
    app = discover(tmp_path)
    route = app.routes[0]
    d = descriptor(tmp_path, "app.py", "os.system", kind="http-query", name="v")
    got = ADAPTER.variants(app, route, d)
    assert got[0] == "query" and "form" in got
    d_unknown = descriptor(tmp_path, "app.py", "os.system", kind=None)
    assert ADAPTER.variants(app, route, d_unknown)[0] == "query"


def test_variants_without_source_use_route_shape(tmp_path: Path):
    root = fixture(tmp_path, "cmd_json_body")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind=None)
    assert ADAPTER.variants(app, app.routes[0], d) == ["query", "json"]


# --------------------------------------------------------------------------------------------
# build_request
# --------------------------------------------------------------------------------------------

def test_build_request_query(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="host")
    spec = ADAPTER.build_request(app, route_for(app, "/ping"), d, "a;touch x", "query")
    assert (spec.method, spec.path, spec.encoding) == ("GET", "/ping", "query")
    assert spec.query == {"host": ["a;touch x"]}
    assert spec.json is None and spec.form is None and spec.body is None and spec.files is None
    assert spec.cookies == {} and spec.headers == {}
    assert "curl" in spec.curl("http://h:1") and "host=a%3Btouch+x" in spec.curl("http://h:1")


def test_build_request_form_with_required_sibling_and_query(tmp_path: Path):
    root = fixture(tmp_path, "cmd_blueprint")
    app = discover(root)
    d = descriptor(root, "blueprints/tools.py", "os.system", kind="http-form", name="name")
    spec = ADAPTER.build_request(app, route_for(app, "/api/exec"), d, "V", "form")
    assert (spec.method, spec.path, spec.encoding) == ("POST", "/api/exec", "form")
    assert spec.form == {"name": ["V"]}
    assert spec.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert spec.query == {}


def test_build_request_json_fills_required_siblings_and_skips_defaulted(tmp_path: Path):
    root = fixture(tmp_path, "cmd_json_body")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-json", name="target")
    spec = ADAPTER.build_request(app, app.routes[0], d, "V", "json")
    assert (spec.method, spec.path, spec.encoding) == ("POST", "/api/jobs", "json")
    # job_type is required and the handler only accepts "scan"; priority has a default and is omitted
    assert spec.json == {"job_type": "scan", "target": "V"}
    assert spec.headers["Content-Type"] == "application/json"
    assert spec.form is None and spec.query == {}


def test_build_request_nested_json_and_typed_siblings(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-json", name="name")
    spec = ADAPTER.build_request(app, route_for(app, "/api/profile"), d, "V", "json")
    assert spec.json == {"user": {"name": "V"}}
    spec = ADAPTER.build_request(app, route_for(app, "/api/profile"),
                                 descriptor(root, "app.py", "os.system", kind="http-json", name="user/name"), "W", "json")
    assert spec.json == {"user": {"name": "W"}}


def test_build_request_path_substitution_is_url_encoded(tmp_path: Path):
    root = fixture(tmp_path, "cmd_path_param")
    app = discover(root)
    route = route_for(app, "/user/<int:uid>/ping/<host>")
    d = descriptor(root, "app.py", 'os.system("ping', kind="http-path", name="host")
    spec = ADAPTER.build_request(app, route, d, "a b;c", "path")
    assert (spec.method, spec.path, spec.encoding) == ("GET", "/user/1/ping/a%20b%3Bc", "path")
    assert spec.query == {} and spec.json is None
    archive = route_for(app, "/archive/<path:name>")
    d2 = descriptor(root, "app.py", 'os.system("tar', kind="http-path", name="name")
    spec2 = ADAPTER.build_request(app, archive, d2, "../x y", "path")
    assert spec2.path == "/archive/../x%20y"                     # path converter keeps slashes
    spec3 = ADAPTER.build_request(app, route_for(app, "/package/<uuid:pid>"), d2, "ignored", "query")
    assert spec3.path == "/package/00000000-0000-4000-8000-000000000001"
    spec4 = ADAPTER.build_request(app, route_for(app, "/color/<any(red,green):color>"), d2, "ignored", "query")
    assert spec4.path == "/color/red"


def test_build_request_header_cookie_and_siblings(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    search = route_for(app, "/api/search")
    d = descriptor(root, "app.py", "os.system", kind="http-header", name="X-Token")
    spec = ADAPTER.build_request(app, search, d, "tok;en", "header")
    assert spec.method == "GET" and spec.path == "/api/search" and spec.encoding == "header"
    assert spec.headers == {"X-Token": "tok;en"}
    # required siblings: q (query) and sid (cookie); defaulted page omitted; limit has no default -> filled with an int
    assert spec.query == {"q": ["sample"], "limit": ["1"]}
    assert spec.cookies == {"sid": "sample"}
    d2 = descriptor(root, "app.py", "os.system", kind="http-cookie", name="sid")
    spec2 = ADAPTER.build_request(app, search, d2, "c;v", "cookie")
    assert spec2.cookies == {"sid": "c;v"} and spec2.encoding == "cookie"
    assert spec2.headers == {"X-Token": "sample"}
    d3 = descriptor(root, "app.py", "os.system", kind="http-query", name="q")
    spec3 = ADAPTER.build_request(app, search, d3, "needle", "query")
    assert spec3.query["q"] == ["needle"] and spec3.cookies == {"sid": "sample"}


def test_build_request_multipart_and_file(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    upload = route_for(app, "/api/upload")
    d_title = descriptor(root, "app.py", "os.system", kind="http-form", name="title")
    spec = ADAPTER.build_request(app, upload, d_title, "T;x", "multipart")
    assert (spec.method, spec.path, spec.encoding) == ("POST", "/api/upload", "multipart")
    assert spec.form == {"title": ["T;x"]}
    assert spec.files == {"doc": {"filename": "sample.txt", "content": "sample", "content_type": "text/plain"}}
    d_file = descriptor(root, "app.py", "os.system", kind="http-file", name="doc", expression="request.files['doc'].filename")
    spec2 = ADAPTER.build_request(app, upload, d_file, "../../etc/x", "multipart")
    assert spec2.files["doc"]["filename"] == "../../etc/x" and spec2.form == {"title": ["sample"]}
    d_content = descriptor(root, "app.py", "os.system", kind="http-file", name="doc", expression="request.files['doc'].read()")
    spec3 = ADAPTER.build_request(app, upload, d_content, "PAYLOAD", "multipart")
    assert spec3.files["doc"]["content"] == "PAYLOAD" and spec3.files["doc"]["filename"] == "sample.txt"
    spec4 = ADAPTER.build_request(app, upload, d_title, "T", "form")
    assert spec4.form == {"title": ["T"]} and "doc" in (spec4.files or {})           # file sibling forces multipart


def test_build_request_raw_body_and_values(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    raw = route_for(app, "/api/raw")
    spec = ADAPTER.build_request(app, raw, descriptor(root, "app.py", "os.system", kind="http-body"), "RAWDATA", "body")
    assert (spec.method, spec.body, spec.encoding) == ("POST", "RAWDATA", "body")
    assert spec.headers["Content-Type"] == "text/plain" and spec.json is None and spec.form is None
    mixed = route_for(app, "/api/mixed")
    d = descriptor(root, "app.py", "os.system", kind="http-any", name="who")
    q = ADAPTER.build_request(app, mixed, d, "V", "query")
    assert q.query == {"who": ["V"]} and q.method == "POST"            # the route only accepts POST
    f = ADAPTER.build_request(app, mixed, d, "V", "form")
    assert f.form == {"who": ["V"]} and f.method == "POST"


def test_build_request_methodview_post_json_and_get(tmp_path: Path):
    root = fixture(tmp_path, "cmd_methodview")
    app = discover(root)
    post = next(r for r in app.routes if r.handler_qualname == "JobAPI.post")
    d = descriptor(root, "app.py", 'os.system("run-job', kind="http-json", name="name")
    spec = ADAPTER.build_request(app, post, d, "V", "json")
    assert (spec.method, spec.path, spec.json) == ("POST", "/jobs", {"name": "V"})
    ping = route_for(app, "/ping")
    dq = descriptor(root, "app.py", 'os.system("ping', kind="http-any", name="host")
    assert ADAPTER.build_request(app, ping, dq, "V", "query").method == "GET"
    assert ADAPTER.build_request(app, ping, dq, "V", "form").method == "POST"


def test_build_request_uses_descriptor_required_inputs_not_seen_statically(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    extra = [InputSpec(name="api_key", location="header", required=True, role="sibling"),
             InputSpec(name="host", location="query", role="tainted")]
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="host", required_inputs=extra)
    spec = ADAPTER.build_request(app, route_for(app, "/ping"), d, "V", "query")
    assert spec.query == {"host": ["V"]} and spec.headers == {"api_key": "sample"}


def test_build_request_name_from_expression_and_fallbacks(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-query", name=None, expression="request.args.get('host')")
    spec = ADAPTER.build_request(app, route_for(app, "/ping"), d, "V", "query")
    assert spec.query == {"host": ["V"]}
    d2 = descriptor(root, "app.py", "os.system", kind="http-query", name=None, expression="request.args")
    spec2 = ADAPTER.build_request(app, route_for(app, "/ping"), d2, "V", "query")
    assert spec2.query == {"host": ["V"]}                              # the only query input of the route
    with pytest.raises(ValueError):
        ADAPTER.build_request(app, route_for(app, "/ping"), d, "V", "teleport")


def test_build_request_is_deterministic_and_does_not_mutate_route(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    route = route_for(app, "/api/search")
    before = route.to_dict()
    d = descriptor(root, "app.py", "os.system", kind="http-query", name="q")
    a = ADAPTER.build_request(app, route, d, "V", "query")
    b = ADAPTER.build_request(app, route, d, "V", "query")
    assert a.to_dict() == b.to_dict()
    assert route.to_dict() == before


def test_requests_round_trip_through_request_spec(tmp_path: Path):
    from pyspector.verify.models import RequestSpec

    root = fixture(tmp_path, "cmd_json_body")
    app = discover(root)
    d = descriptor(root, "app.py", "os.system", kind="http-json", name="target")
    spec = ADAPTER.build_request(app, app.routes[0], d, "V", "json")
    assert RequestSpec.from_dict(spec.to_dict()).to_dict() == spec.to_dict()
