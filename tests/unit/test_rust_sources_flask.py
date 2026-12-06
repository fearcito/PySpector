"""Flask request sources of the Rust core.

Flask's ``request`` is a global proxy, so a handler's parameters are only its URL variables; the engine's
rules knew ``request.args/form/get`` and a few subscript containers.  The fixture ``flask_sources.py``
carries a vulnerable handler and a safe look-alike for ``request.values/cookies/headers/files/data/json/
view_args/stream`` (also through ``flask.request``, aliases, inline use, ``or`` defaults, helper
functions, blueprints, ``MethodView`` and ``add_url_rule``); the expectations come from its markers.
"""
from __future__ import annotations

from typing import Any, Dict, List

import pytest

from test_rust_sources_support import (
    expected_set, group_markers, issue_at, payload, reported, safe_lines, scan_files, scan_group)


@pytest.fixture(scope="module")
def issues() -> list:
    return scan_group("flask")


def finding(issues: list, function: str) -> Dict[str, Any]:
    hits = [i for i in issues if (payload(i)["function"] or {}).get("qualname") == function]
    assert len(hits) == 1, f"{function}: {[(i.rule_id, i.line_number) for i in hits]}"
    return payload(hits[0])


def test_reported_set_is_exactly_the_marked_set(issues: list) -> None:
    got, want = reported(issues), expected_set("flask")
    assert not (want - got) and not (got - want), f"missing={sorted(want - got)} extra={sorted(got - want)}"


def test_safe_lookalikes_stay_silent(issues: list) -> None:
    lines = safe_lines("flask")
    assert len(lines) >= 8
    assert not [i for i in issues if (i.file_path, i.line_number) in lines]


@pytest.mark.parametrize("marker", [m for m in group_markers("flask") if m.flag == "VULN"], ids=lambda m: f"L{m.line}")
def test_every_finding_names_its_source_kind_and_input(issues: list, marker) -> None:
    d = payload(issue_at(issues, marker.file, marker.line, marker.rule))
    assert d["source"] is not None and d["source"]["kind"] == marker.kind
    if marker.name:
        assert d["source"]["name"] == marker.name


@pytest.mark.parametrize("function,path,methods", [
    ("values_get", "/values", ["GET"]),
    ("files_upload", "/files", ["POST"]),
    ("view_args_get", "/view-args/<name>", ["GET"]),
    ("blueprint_values", "/api/bp-values", ["GET"]),              # blueprint url_prefix
    ("JobView.get", "/jobs/<job_id>", ["GET"]),                   # MethodView + add_url_rule(view_func=as_view)
    ("JobView.post", "/jobs/<job_id>", ["POST"]),
    ("registered_view", "/registered", ["GET"]),                  # add_url_rule("/registered", view_func=fn)
    ("PingView.dispatch_request", "/ping-view", ["GET"]),         # flask.views.View (not Django's View)
])
def test_route_context(issues: list, function: str, path: str, methods: List[str]) -> None:
    fw = finding(issues, function)["framework"]
    assert fw["name"] == "flask"
    assert fw["route"]["path"] == path and fw["route"]["methods"] == methods


@pytest.mark.parametrize("function,encoding", [
    ("cookies_get", "cookie"), ("headers_get", "header"), ("files_upload", "multipart"),
    ("data_body", "body"), ("json_attribute", "json"), ("view_args_get", "path"), ("stream_body", "body"),
])
def test_request_encoding_follows_the_source_kind(issues: list, function: str, encoding: str) -> None:
    assert finding(issues, function)["inputs"]["encoding"] == encoding


def test_values_are_http_any_and_pick_the_encoding_from_the_verb(issues: list) -> None:
    get = finding(issues, "values_get")
    assert get["source"]["kind"] == "http-any" and get["inputs"]["encoding"] == "query"
    post = finding(issues, "JobView.post")
    assert post["source"]["kind"] == "http-any" and post["inputs"]["encoding"] == "form"


def test_path_variables_of_a_method_view_are_seeded_input(issues: list) -> None:
    d = finding(issues, "JobView.get")
    assert d["source"]["kind"] == "http-path" and d["source"]["name"] == "job_id"
    assert [t["kind"] for t in d["trace"]] == ["source", "sink"]


def test_qualified_global_and_alias_forms(issues: list) -> None:
    q = finding(issues, "qualified_global")
    assert q["source"]["expression"] == 'flask.request.cookies.get("token")' and q["source"]["name"] == "token"
    a = finding(issues, "alias_cookies")
    assert a["source"]["expression"] == "request.cookies"
    assert a["source"]["name"] == "job"     # the key read from the alias, not the `.get` method
    assert [t["kind"] for t in a["trace"]] == ["source", "assign", "sink"]


def test_helper_function_receives_the_inline_read_through_its_parameter(issues: list) -> None:
    d = finding(issues, "run_job")
    assert [t["kind"] for t in d["trace"]] == ["source", "call-arg", "param", "sink"]
    assert d["framework"]["route"]["path"] == "/forward"
    assert d["source"]["name"] == "job" and d["flow_shape"] == "wrapper-call"


def test_inline_and_boolop_forms(issues: list) -> None:
    inline = finding(issues, "inline_cookie")
    assert [t["kind"] for t in inline["trace"]] == ["source", "sink"]
    assert inline["sink"]["arg_expression"] == '"ls " + request.cookies.get("dir")'
    boolop = finding(issues, "boolop_header")
    assert boolop["source"]["name"] == "X-Cmd" and [t["kind"] for t in boolop["trace"]] == ["source", "assign", "sink"]


def test_other_sink_families(issues: list) -> None:
    redirect = [i for i in issues if i.rule_id == "OPEN_REDIRECT001"]
    assert len(redirect) == 1 and payload(redirect[0])["source"]["name"] == "next"
    shell = [i for i in issues if i.rule_id == "PY106"]
    assert len(shell) == 1 and payload(shell[0])["source"]["name"] == "X-Shell"


def test_request_inputs_of_a_handler_are_listed(issues: list) -> None:
    d = finding(issues, "cookies_get")
    assert ("cookie", "theme") in {(n["location"], n["name"]) for n in d["inputs"]["names"]}
    assert d["inputs"]["tainted"] == "theme"
    assert finding(issues, "values_get")["inputs"]["tainted"] == "host"


def test_parameter_named_like_the_proxy_shadows_it() -> None:
    src = (
        "import os\n"
        "from flask import request\n\n\n"
        "def build(request):\n"
        "    os.system(request.cookies.get('x'))\n\n\n"
        "def build_local(url):\n"
        "    request = {'cookies': url}\n"
        "    os.system(request.cookies.get('x'))\n"
    )
    assert scan_files({"shadow.py": src}) == []


def test_without_the_import_request_is_just_a_name() -> None:
    src = (
        "import os\n"
        "from flask import Flask\n\n"
        "app = Flask(__name__)\n\n\n"
        "@app.route('/x')\n"
        "def view():\n"
        "    os.system(request.cookies.get('x'))\n"
        "    return 'ok'\n"
    )
    # `request` is never imported from flask here: not the proxy
    assert [i for i in scan_files({"no_import.py": src}) if i.rule_id == "PY103"] == []


def test_established_rule_sources_keep_their_behaviour() -> None:
    # `request.args.get` is a rule source: unchanged, and not part of the request model
    src = (
        "import os\n"
        "from flask import Flask, request\n\n"
        "app = Flask(__name__)\n\n\n"
        "@app.route('/x')\n"
        "def view():\n"
        "    host = request.args.get('host')\n"
        "    os.system('ping ' + host)\n"
        "    return 'ok'\n"
    )
    hits = scan_files({"rule_source.py": src})
    assert [(i.rule_id, i.line_number) for i in hits] == [("PY103", 10)]
    d = payload(hits[0])
    assert d["source"]["expression"] == "request.args.get('host')" and d["source"]["kind"] == "http-query"
    assert [t["kind"] for t in d["trace"]] == ["source", "assign", "sink"]


def test_issue_set_is_deterministic() -> None:
    runs = {tuple(sorted((i.file_path, i.rule_id, i.line_number) for i in scan_group("flask"))) for _ in range(4)}
    assert len(runs) == 1
