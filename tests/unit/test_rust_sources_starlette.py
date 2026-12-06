"""Starlette / FastAPI request sources of the Rust core.

Starlette endpoints are plain functions (or ``HTTPEndpoint`` classes) registered through ``Route`` /
``Mount`` / ``add_route``; nothing but the registration marks them as handlers.  The fixture
``starlette_sources.py`` carries a vulnerable endpoint and a safe look-alike for ``request.query_params``,
``request.path_params``, ``await request.json()/form()/body()``, headers and cookies, plus FastAPI
functions registered with ``add_api_route``; the expectations come from its markers.
"""
from __future__ import annotations

from typing import Any, Dict, List

import pytest

from test_rust_sources_support import (
    expected_set, group_markers, issue_at, payload, reported, safe_lines, scan_files, scan_group)


@pytest.fixture(scope="module")
def issues() -> list:
    return scan_group("starlette")


def finding(issues: list, function: str) -> Dict[str, Any]:
    hits = [i for i in issues if (payload(i)["function"] or {}).get("qualname") == function]
    assert len(hits) == 1, f"{function}: {[(i.rule_id, i.line_number) for i in hits]}"
    return payload(hits[0])


def test_reported_set_is_exactly_the_marked_set(issues: list) -> None:
    got, want = reported(issues), expected_set("starlette")
    assert not (want - got) and not (got - want), f"missing={sorted(want - got)} extra={sorted(got - want)}"


def test_safe_lookalikes_stay_silent(issues: list) -> None:
    lines = safe_lines("starlette")
    assert len(lines) >= 6
    assert not [i for i in issues if (i.file_path, i.line_number) in lines]


@pytest.mark.parametrize("marker", [m for m in group_markers("starlette") if m.flag == "VULN"], ids=lambda m: f"L{m.line}")
def test_every_finding_names_its_source_kind_and_input(issues: list, marker) -> None:
    d = payload(issue_at(issues, marker.file, marker.line, marker.rule))
    assert d["source"] is not None and d["source"]["kind"] == marker.kind
    if marker.name:
        assert d["source"]["name"] == marker.name


@pytest.mark.parametrize("function,path,methods", [
    ("query_params", "/query", ["GET"]),
    ("path_params", "/path/{name}", ["GET"]),
    ("json_body", "/json", ["POST"]),
    ("form_body", "/form", ["POST"]),
    ("raw_body", "/body", ["POST"]),
    ("header_value", "/header", ["GET"]),
    ("cookie_value", "/cookie", ["GET"]),
    ("Echo.get", "/echo", ["GET"]),                      # HTTPEndpoint registered by Route("/echo", Echo)
    ("Echo.post", "/echo", ["POST"]),
    ("mounted_inner", "/inner/token", ["GET"]),          # Mount("/inner", routes=[Route("/token", ...)])
    ("added_route", "/added", ["GET"]),                  # app.add_route("/added", endpoint)
])
def test_starlette_route_context(issues: list, function: str, path: str, methods: List[str]) -> None:
    fw = finding(issues, function)["framework"]
    assert fw["name"] == "starlette"
    assert fw["route"]["path"] == path and fw["route"]["methods"] == methods


@pytest.mark.parametrize("function,path", [("api_registered", "/api/registered"), ("api_with_request", "/api/request")])
def test_fastapi_add_api_route_context(issues: list, function: str, path: str) -> None:
    fw = finding(issues, function)["framework"]
    assert fw["name"] == "fastapi" and fw["route"]["path"] == path and fw["route"]["methods"] == ["GET"]


def test_fastapi_registered_function_parameters_are_query_input(issues: list) -> None:
    d = finding(issues, "api_registered")
    assert d["source"]["kind"] == "http-query" and d["source"]["name"] == "host"
    assert [t["kind"] for t in d["trace"]] == ["source", "sink"]
    assert d["inputs"]["encoding"] == "query"


@pytest.mark.parametrize("function,encoding", [
    ("query_params", "query"), ("path_params", "path"), ("json_body", "json"), ("form_body", "form"),
    ("raw_body", "body"), ("header_value", "header"), ("cookie_value", "cookie"),
])
def test_request_encoding_follows_the_source_kind(issues: list, function: str, encoding: str) -> None:
    assert finding(issues, function)["inputs"]["encoding"] == encoding


def test_json_and_form_reads_name_the_key_that_reaches_the_sink(issues: list) -> None:
    j = finding(issues, "json_body")["source"]
    assert (j["kind"], j["name"]) == ("http-json", "cmd")
    f = finding(issues, "form_body")["source"]
    assert (f["kind"], f["name"]) == ("http-form", "cmd")
    assert f["expression"] == 'form.get("cmd")'   # the existing `request.form.get` rule matches the alias


def test_trace_of_an_assigned_read(issues: list) -> None:
    d = finding(issues, "query_params")
    assert [t["kind"] for t in d["trace"]] == ["source", "assign", "sink"]
    assert d["trace"][0]["expression"].startswith("request.query_params.get(")
    assert d["sink"]["call"] == "os.system" and d["flow_shape"] == "concat"


def test_annotated_request_parameter_is_evidence_without_a_route(issues: list) -> None:
    d = finding(issues, "annotated_helper")
    assert d["source"]["kind"] == "http-query" and d["source"]["name"] == "q"
    assert [t["kind"] for t in d["trace"]] == ["source", "sink"]


def test_other_sink_families_are_reached_from_starlette_reads(issues: list) -> None:
    rules = {i.rule_id for i in issues}
    assert {"PY103", "PY106", "PY002", "SSRF_001"} <= rules
    ssrf = [i for i in issues if i.rule_id == "SSRF_001"]
    assert len(ssrf) == 1 and payload(ssrf[0])["source"]["name"] == "url"


def test_shell_true_finding_is_still_the_ast_rule_but_now_names_its_source(issues: list) -> None:
    d = payload([i for i in issues if i.rule_id == "PY106"][0])
    assert d["source"]["kind"] == "http-query" and d["source"]["name"] == "cmd"


def test_client_response_json_is_network_data_not_a_request_source(issues: list) -> None:
    d = finding(issues, "client_response")
    assert d["source"]["kind"] == "network"
    assert d["framework"]["name"] is None


def test_request_attributes_that_are_not_input_never_taint() -> None:
    src = (
        "import os\n"
        "from starlette.responses import PlainTextResponse\n"
        "from starlette.routing import Route\n\n\n"
        "async def endpoint(request):\n"
        "    os.system(request.method)\n"
        "    os.system(request.app.state.cmd)\n"
        "    os.system(str(request.client))\n"
        "    os.system(request.scope['type'])\n"
        "    return PlainTextResponse('x')\n\n\n"
        "routes = [Route('/x', endpoint)]\n"
    )
    assert scan_files({"not_input.py": src}) == []


def test_request_without_framework_evidence_is_not_a_request() -> None:
    src = (
        "import os\n\n\n"
        "def run(request):\n"
        "    os.system(request.query_params['cmd'])\n\n\n"
        "def run_json(request):\n"
        "    data = request.json()\n"
        "    os.system(data['cmd'])\n"
    )
    # no framework import, nothing registers the functions, no annotation: `request` is just a name
    hits = scan_files({"plain.py": src})
    assert [(i.rule_id, i.line_number) for i in hits if i.line_number == 5] == []


def test_issue_set_is_deterministic() -> None:
    runs = {tuple(sorted((i.file_path, i.rule_id, i.line_number) for i in scan_group("starlette"))) for _ in range(4)}
    assert len(runs) == 1
