"""aiohttp request sources and handler coverage of the Rust core.

``run_scan`` used to report nothing for aiohttp handlers registered by call (``add_get``, ``add_route``,
``web.get``, ``web.view``, resources, bound methods, sub-applications): only handlers decorated through a
``RouteTableDef`` were seeded.  The fixture ``aiohttp_sources.py`` carries a vulnerable handler and a safe
look-alike for every newly modelled request read (query, match_info, post()/json()/text()/read(),
headers, cookies, rel_url.query, multipart, content); the expectations come from its markers.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

from test_rust_sources_support import (
    expected_set, group_markers, issue_at, payload, read_fixture, reported, safe_lines, scan_files, scan_group)

FILE = "aiohttp_sources.py"


@pytest.fixture(scope="module")
def issues() -> list:
    return scan_group("aiohttp")


def by_function(issues: list) -> Dict[str, List[Any]]:
    out: Dict[str, List[Any]] = {}
    for i in issues:
        out.setdefault(payload(i)["function"]["qualname"] if payload(i)["function"] else "?", []).append(i)
    return out


def finding(issues: list, function: str) -> Dict[str, Any]:
    hits = by_function(issues).get(function, [])
    assert len(hits) == 1, f"{function}: {[(i.rule_id, i.line_number) for i in hits]}"
    return payload(hits[0])


def test_reported_set_is_exactly_the_marked_set(issues: list) -> None:
    got, want = reported(issues), expected_set("aiohttp")
    assert not (want - got) and not (got - want), f"missing={sorted(want - got)} extra={sorted(got - want)}"


def test_safe_lookalikes_stay_silent(issues: list) -> None:
    lines = safe_lines("aiohttp")
    assert len(lines) >= 10
    assert not [i for i in issues if (i.file_path, i.line_number) in lines]


def test_fixture_is_the_input_of_the_scan_not_a_stale_copy() -> None:
    # the fixture really carries both kinds of marker (guards against an accidentally emptied file)
    flags = [m.flag for m in group_markers("aiohttp")]
    assert flags.count("VULN") >= 25 and flags.count("SAFE") >= 10


@pytest.mark.parametrize("marker", [m for m in group_markers("aiohttp") if m.flag == "VULN"], ids=lambda m: f"L{m.line}")
def test_every_finding_names_its_source_kind_and_input(issues: list, marker) -> None:
    d = payload(issue_at(issues, marker.file, marker.line, marker.rule))
    assert d["source"] is not None
    assert d["source"]["kind"] == marker.kind
    if marker.name:
        assert d["source"]["name"] == marker.name
    assert d["trace"][-1]["kind"] == "sink" and d["trace"][0]["kind"] in ("source", "param")


# ---- framework / route / inputs context of the newly covered handlers -----------------------------

@pytest.mark.parametrize("function,path,methods", [
    ("h_query", "/query", ["GET"]),
    ("h_match_info", "/match/{name}", ["GET"]),
    ("h_post", "/post", ["POST"]),
    ("h_json", "/json", ["POST"]),
    ("h_multipart", "/multipart", ["POST"]),
    ("h_route", "/route", ["GET"]),                       # add_route("GET", path, handler)
    ("h_resource", "/res/{rid}", ["GET"]),                # resource.add_route("GET", handler)
    ("h_web_get", "/web-get", ["GET"]),                   # app.add_routes([web.get(...)])
    ("h_web_post", "/web-post", ["POST"]),
    ("Server.handle_bound", "/bound", ["GET"]),           # router.add_get("/bound", self.handle_bound)
    ("h_sub_ping", "/sub/ping", ["GET"]),                 # sub.router.add_get + app.add_subapp("/sub", sub)
    ("deco_query", "/deco/query", ["GET"]),               # RouteTableDef decorator
    ("ItemView.get", "/items", ["GET"]),                  # app.router.add_view / web.View
    ("ItemView.post", "/items", ["POST"]),
])
def test_route_context(issues: list, function: str, path: str, methods: List[str]) -> None:
    fw = finding(issues, function)["framework"]
    assert fw["name"] == "aiohttp"
    assert fw["route"]["path"] == path and fw["route"]["methods"] == methods
    assert fw["route"]["handler"] == function


def test_forwarded_flow_reports_the_entry_point_of_the_request(issues: list) -> None:
    d = finding(issues, "run_job")
    # the sink sits in a plain helper; framework/route describe the handler the cookie came in through
    assert d["framework"]["route"]["path"] == "/forward"
    assert d["function"]["qualname"] == "run_job"
    assert [t["kind"] for t in d["trace"]] == ["source", "call-arg", "param", "sink"]
    assert d["source"]["kind"] == "http-cookie" and d["source"]["name"] == "job"
    assert d["source"]["expression"] == 'request.cookies.get("job")'
    assert d["inputs"]["encoding"] == "cookie"


@pytest.mark.parametrize("function,encoding", [
    ("h_query", "query"), ("h_match_info", "path"), ("h_post", "form"), ("h_json", "json"),
    ("h_text", "body"), ("h_read", "body"), ("h_headers", "header"), ("h_cookies", "cookie"),
    ("h_rel_url", "query"), ("h_multipart", "multipart"), ("h_content", "body"),
])
def test_request_encoding_follows_the_source_kind(issues: list, function: str, encoding: str) -> None:
    assert finding(issues, function)["inputs"]["encoding"] == encoding


def test_request_inputs_of_the_handler_are_listed(issues: list) -> None:
    def names(function: str) -> set:
        return {(n["location"], n["name"]) for n in finding(issues, function)["inputs"]["names"]}

    assert ("query", "host") in names("h_query")
    assert ("path", "name") in names("h_match_info")
    assert ("cookie", "job") in names("h_cookies")
    assert ("header", "X-Who") in names("h_headers")
    assert ("query", "target") in names("h_rel_url")
    assert ("path", "rid") in names("h_resource")
    tainted = finding(issues, "h_cookies")["inputs"]["tainted"]
    assert tainted == "job"


def test_trace_of_an_assigned_read_and_of_an_inline_read(issues: list) -> None:
    assigned = finding(issues, "h_query")
    assert [t["kind"] for t in assigned["trace"]] == ["source", "assign", "sink"]
    assert assigned["trace"][0]["expression"] == 'request.query.get("host", "localhost")'
    assert assigned["flow_shape"] == "concat"
    inline = finding(issues, "h_inline")
    assert [t["kind"] for t in inline["trace"]] == ["source", "sink"]
    assert inline["source"]["expression"] == 'request.query["dir"]'
    assert inline["sink"]["arg_expression"] == '"ls " + request.query["dir"]'


def test_awaited_reads_name_the_awaited_call_as_source(issues: list) -> None:
    text = finding(issues, "h_text")["source"]
    assert text["expression"] == "await request.text()" and text["kind"] == "http-body" and text["name"] is None
    post = finding(issues, "h_web_post")["source"]
    assert post["expression"] == "await request.post()" and (post["kind"], post["name"]) == ("http-form", "arg")
    multi = finding(issues, "h_multipart")
    assert multi["source"]["expression"] == "await request.multipart()" and multi["source"]["kind"] == "http-file"
    assert [t["kind"] for t in multi["trace"]] == ["source", "assign", "assign", "assign", "sink"]


def test_class_based_views_read_the_request_through_self(issues: list) -> None:
    get = finding(issues, "ItemView.get")
    assert get["source"]["expression"] == 'self.request.query.get("item")'
    assert get["function"]["class"] == "ItemView"
    post = finding(issues, "ItemView.post")
    assert post["source"]["expression"] == "await self.request.json()" and post["source"]["name"] == "cmd"


def test_existing_aiohttp_findings_keep_their_payload(issues: list) -> None:
    # RouteTableDef handlers were already seeded by the engine: same trace shape as before
    d = finding(issues, "deco_query")
    assert [t["kind"] for t in d["trace"]] == ["param", "source", "assign", "sink"]
    assert d["source"]["kind"] == "http-query" and d["source"]["name"] == "host"


def test_shell_true_finding_is_still_the_ast_rule_but_now_names_its_source(issues: list) -> None:
    hits = [i for i in issues if i.rule_id == "PY106"]
    assert len(hits) == 1
    d = payload(hits[0])
    assert d["source"]["kind"] == "http-query" and d["source"]["name"] == "cmd"
    assert d["framework"]["route"]["path"] == "/subprocess"


# ---- negative cases ---------------------------------------------------------------------------------

def test_client_session_response_is_not_a_request_source(issues: list) -> None:
    lines = [m.line for m in group_markers("aiohttp") if m.flag == "SAFE" and m.text.startswith("os.system(data[\"cmd\"])")]
    assert len(lines) == 1
    assert not [i for i in issues if i.line_number == lines[0]]


def test_aiohttp_client_calls_alone_produce_no_finding() -> None:
    src = (
        "import os\n"
        "import aiohttp\n"
        "from aiohttp import web\n\n\n"
        "async def pull(url):\n"
        "    async with aiohttp.ClientSession() as session:\n"
        "        async with session.get(url) as resp:\n"
        "            data = await resp.json()\n"
        "            os.system(data['cmd'])\n\n\n"
        "async def pull_text(session, url):\n"
        "    resp = await session.get(url)\n"
        "    text = await resp.text()\n"
        "    os.system(text)\n\n\n"
        "async def handler(request):\n"
        "    return web.Response(text='x')\n\n\n"
        "app = web.Application()\n"
        "app.router.add_get('/x', handler)\n"
    )
    assert scan_files({"client_only.py": src}) == []


def test_request_named_values_outside_handlers_are_not_sources() -> None:
    src = (
        "import os\n"
        "from aiohttp import web\n\n\n"
        "def build(url):\n"
        "    request = {'query': url}\n"
        "    os.system('ping ' + request['query'])\n\n\n"
        "class Job:\n"
        "    def __init__(self, request):\n"
        "        self.request = request\n\n"
        "    def run(self):\n"
        "        os.system(self.request.query)\n\n\n"
        "def helper(request):\n"
        "    os.system(request.query['host'])\n\n\n"
        "async def handler(request):\n"
        "    return web.Response(text='x')\n\n\n"
        "app = web.Application()\n"
        "app.router.add_get('/x', handler)\n"
    )
    assert scan_files({"names_only.py": src}) == []


def test_application_state_and_method_of_the_request_are_not_input() -> None:
    src = (
        "import os\n"
        "from aiohttp import web\n\n\n"
        "async def handler(request):\n"
        "    os.system(request.app['cmd'])\n"
        "    os.system(request.method)\n"
        "    os.system(request.config_dict['cmd'])\n"
        "    return web.Response(text='x')\n\n\n"
        "app = web.Application()\n"
        "app.router.add_get('/x', handler)\n"
    )
    assert scan_files({"state_only.py": src}) == []


def test_issue_set_is_deterministic() -> None:
    runs = {tuple(sorted((i.file_path, i.rule_id, i.line_number) for i in scan_group("aiohttp"))) for _ in range(4)}
    assert len(runs) == 1


def test_sub_application_prefix_is_applied_across_a_factory() -> None:
    src = (
        "import os\n"
        "from aiohttp import web\n\n\n"
        "async def ping(request):\n"
        "    os.system('ping ' + request.query['host'])\n"
        "    return web.Response(text='ok')\n\n\n"
        "def build_tools():\n"
        "    tools = web.Application()\n"
        "    tools.router.add_get('/ping', ping)\n"
        "    return tools\n\n\n"
        "def build_api():\n"
        "    api = web.Application()\n"
        "    api.add_subapp('/tools', build_tools())\n"
        "    return api\n\n\n"
        "def create_app():\n"
        "    app = web.Application()\n"
        "    app.add_subapp('/api/v1/', build_api())\n"
        "    return app\n"
    )
    hits = scan_files({"nested.py": src})
    assert [(i.rule_id, i.line_number) for i in hits] == [("PY103", 6)]
    d = payload(hits[0])
    assert d["framework"]["route"]["path"] == "/api/v1/tools/ping"
    assert d["source"]["kind"] == "http-query" and d["source"]["name"] == "host"


def test_route_table_mounted_on_a_sub_application_gets_the_prefix() -> None:
    src = (
        "import os\n"
        "from aiohttp import web\n\n"
        "routes = web.RouteTableDef()\n\n\n"
        "@routes.get('/run')\n"
        "async def run(request):\n"
        "    os.system(request.cookies.get('job'))\n"
        "    return web.Response(text='ok')\n\n\n"
        "def create_app():\n"
        "    admin = web.Application()\n"
        "    admin.add_routes(routes)\n"
        "    app = web.Application()\n"
        "    app.add_subapp('/admin', admin)\n"
        "    return app\n"
    )
    hits = scan_files({"admin_app.py": src})
    assert [(i.rule_id, i.line_number) for i in hits] == [("PY103", 9)]
    assert payload(hits[0])["framework"]["route"]["path"] == "/admin/run"


def test_sources_are_found_across_files_through_the_registration() -> None:
    views = (
        "import os\n"
        "from aiohttp import web\n\n\n"
        "async def search(request):\n"
        "    os.system('grep ' + request.query['q'])\n"
        "    return web.Response(text='ok')\n"
    )
    app = (
        "from aiohttp import web\n"
        "from shop import views\n\n\n"
        "def create_app():\n"
        "    app = web.Application()\n"
        "    app.router.add_get('/search', views.search)\n"
        "    return app\n"
    )
    hits = scan_files({"shop/views.py": views, "shop/app.py": app})
    assert [(i.file_path, i.rule_id, i.line_number) for i in hits] == [("shop/views.py", "PY103", 6)]
    d = payload(hits[0])
    assert d["framework"]["route"]["path"] == "/search" and d["source"]["kind"] == "http-query"


def test_fixture_text_matches_what_the_tests_assume() -> None:
    src = read_fixture(FILE)
    assert "aiohttp.ClientSession" not in src or "s_client_response" in src
    assert json.dumps(sorted({m.rule for m in group_markers("aiohttp") if m.flag == "VULN"})) == '["PY103", "PY106"]'
