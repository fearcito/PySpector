"""Django / DRF request sources and handler parameters of the Rust core.

Django views are plain functions or class-based views mapped by a urlconf, DRF views are ``APIView`` /
``ViewSet`` methods and ``@api_view`` functions.  The engine's rules knew ``request.GET/POST.get`` and a
few subscript containers; ``COOKIES/META/FILES/body/headers`` reads, DRF ``request.data`` /
``query_params`` and the URL variables of resolved routes were not sources.  The fixtures
``django_sources.py`` / ``drf_sources.py`` (with their urlconfs) carry a vulnerable view and a safe
look-alike for each; the expectations come from their markers.
"""
from __future__ import annotations

from typing import Any, Dict, List

import pytest

from test_rust_sources_support import (
    expected_set, group_markers, issue_at, payload, reported, safe_lines, scan_files, scan_group)


@pytest.fixture(scope="module", params=["django", "drf"])
def group(request) -> str:
    return request.param


@pytest.fixture(scope="module")
def django_issues() -> list:
    return scan_group("django")


@pytest.fixture(scope="module")
def drf_issues() -> list:
    return scan_group("drf")


def finding(issues: list, function: str) -> Dict[str, Any]:
    hits = [i for i in issues if (payload(i)["function"] or {}).get("qualname") == function]
    assert len(hits) == 1, f"{function}: {[(i.rule_id, i.line_number) for i in hits]}"
    return payload(hits[0])


@pytest.fixture(scope="module")
def scans(django_issues: list, drf_issues: list) -> Dict[str, list]:
    return {"django": django_issues, "drf": drf_issues}


def test_reported_set_is_exactly_the_marked_set(scans: Dict[str, list], group: str) -> None:
    got, want = reported(scans[group]), expected_set(group)
    assert not (want - got) and not (got - want), f"missing={sorted(want - got)} extra={sorted(got - want)}"


def test_safe_lookalikes_stay_silent(scans: Dict[str, list], group: str) -> None:
    lines = safe_lines(group)
    assert len(lines) >= 3
    assert not [i for i in scans[group] if (i.file_path, i.line_number) in lines]


@pytest.mark.parametrize("name", ["django", "drf"])
def test_every_finding_names_its_source_kind_and_input(scans: Dict[str, list], name: str) -> None:
    markers = [m for m in group_markers(name) if m.flag == "VULN"]
    assert len(markers) >= 10
    for m in markers:
        d = payload(issue_at(scans[name], m.file, m.line, m.rule))
        assert d["source"] is not None and d["source"]["kind"] == m.kind, (m.line, d["source"])
        if m.name:
            assert d["source"]["name"] == m.name, (m.line, d["source"])


# ---- Django -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("function,path", [
    ("cookies_get", "/cookies/"), ("meta_get", "/meta/"), ("headers_get", "/headers/"), ("files_get", "/files/"),
    ("body_raw", "/body/"), ("detail", "/detail/<str:pk>/"), ("kwargs_view", "/kwargs/<str:name>/"),
])
def test_function_view_route_context(django_issues: list, function: str, path: str) -> None:
    fw = finding(django_issues, function)["framework"]
    assert fw["name"] == "django" and fw["route"]["path"] == path


@pytest.mark.parametrize("function,path,methods", [
    ("Panel.get", "/panel/<str:section>/", ["GET"]),
    ("Panel.post", "/panel/<str:section>/", ["POST"]),
])
def test_class_based_view_route_context(django_issues: list, function: str, path: str, methods: List[str]) -> None:
    fw = finding(django_issues, function)["framework"]
    assert fw["name"] == "django" and fw["route"]["path"] == path and fw["route"]["methods"] == methods


@pytest.mark.parametrize("function,encoding", [
    ("cookies_get", "cookie"), ("meta_get", "header"), ("headers_get", "header"), ("files_get", "multipart"),
    ("body_raw", "body"), ("detail", "path"),
])
def test_request_encoding_follows_the_source_kind(django_issues: list, function: str, encoding: str) -> None:
    assert finding(django_issues, function)["inputs"]["encoding"] == encoding


def test_url_variables_of_a_resolved_route_are_seeded(django_issues: list) -> None:
    d = finding(django_issues, "detail")
    assert d["source"] == {**d["source"], "kind": "http-path", "name": "pk", "expression": "pk"}
    assert [t["kind"] for t in d["trace"]] == ["source", "sink"]
    assert {(n["location"], n["name"]) for n in d["inputs"]["names"]} >= {("path", "pk")}
    panel = finding(django_issues, "Panel.get")
    assert panel["source"]["name"] == "section"


def test_kwargs_of_a_view_name_the_url_keyword_that_is_read(django_issues: list) -> None:
    d = finding(django_issues, "kwargs_view")
    assert d["source"]["kind"] == "http-path" and d["source"]["name"] == "name"


def test_defaulted_parameter_that_the_route_does_not_name_is_not_input(django_issues: list) -> None:
    assert not [i for i in django_issues if (payload(i)["function"] or {}).get("qualname") == "default_param_view"]


def test_class_based_views_read_the_request_through_self(django_issues: list) -> None:
    post = finding(django_issues, "Panel.post")
    assert post["source"]["expression"] == 'self.request.COOKIES.get("panel")'
    page = finding(django_issues, "Page.get_context_data")
    assert page["source"]["expression"] == 'self.request.META.get("HTTP_X_EXTRA")'
    assert page["function"]["class"] == "Page"
    item = finding(django_issues, "Item.get_object")
    assert item["source"]["expression"] == 'self.kwargs["slug"]' and item["source"]["kind"] == "http-path"


def test_annotated_helper_and_forwarded_read(django_issues: list) -> None:
    typed = finding(django_issues, "typed_helper")
    assert typed["source"]["name"] == "h" and [t["kind"] for t in typed["trace"]] == ["source", "sink"]
    forwarded = finding(django_issues, "run_job")
    assert [t["kind"] for t in forwarded["trace"]] == ["source", "call-arg", "param", "sink"]
    assert forwarded["framework"]["route"]["path"] == "/forward/"


def test_shell_true_finding_is_still_the_ast_rule_but_now_names_its_source(django_issues: list) -> None:
    hits = [i for i in django_issues if i.rule_id == "PY106"]
    assert len(hits) == 1
    d = payload(hits[0])
    assert d["source"]["kind"] == "http-header" and d["source"]["name"] == "X-Shell"


def test_redirect_sink_from_a_cookie(django_issues: list) -> None:
    hits = [i for i in django_issues if i.rule_id == "OPEN_REDIRECT001"]
    assert len(hits) == 1 and payload(hits[0])["source"]["name"] == "next"


# ---- DRF --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("function,path,methods", [
    ("Scan.post", "/scan/", ["POST"]),
    ("Scan.patch", "/scan/", ["PATCH"]),
    ("Tasks.list", "/v1/tasks/", ["GET"]),
    ("Tasks.retrieve", "/v1/tasks/{pk}/", ["GET"]),
    ("Tasks.trigger", "/v1/tasks/trigger/", ["POST"]),
    ("hook", "/hook/", ["POST"]),
    ("named_hook", "/hook/<str:name>/", ["GET"]),
])
def test_drf_route_context(drf_issues: list, function: str, path: str, methods: List[str]) -> None:
    fw = finding(drf_issues, function)["framework"]
    assert fw["name"] == "drf" and fw["route"]["path"] == path and fw["route"]["methods"] == methods


@pytest.mark.parametrize("function,kind,name", [
    ("Scan.post", "http-body", "target"),
    ("Scan.patch", "http-query", "mode"),
    ("Scan.put", "http-file", "doc"),
    ("Scan.delete", "http-body", "path"),
    ("Tasks.list", "http-query", "q"),
    ("hook", "http-body", "cmd"),
])
def test_drf_reads(drf_issues: list, function: str, kind: str, name: str) -> None:
    d = finding(drf_issues, function)
    assert (d["source"]["kind"], d["source"]["name"]) == (kind, name)


def test_viewset_and_api_view_url_variables_are_seeded(drf_issues: list) -> None:
    # `Scan` is registered under "scan/" and "scan/<str:scan_id>/": the variable counts for the class
    scan = finding(drf_issues, "Scan.get")
    assert scan["source"]["kind"] == "http-path" and scan["source"]["name"] == "scan_id"
    retrieve = finding(drf_issues, "Tasks.retrieve")
    assert retrieve["source"]["name"] == "pk" and retrieve["framework"]["route"]["path"] == "/v1/tasks/{pk}/"
    hook = finding(drf_issues, "named_hook")
    assert hook["source"]["name"] == "name" and hook["source"]["kind"] == "http-path"


def test_drf_authenticated_principal_is_not_an_input(drf_issues: list) -> None:
    assert not [i for i in drf_issues if (payload(i)["function"] or {}).get("qualname") == "safe_user"]


def test_drf_shell_true_action_keeps_its_ast_rule(drf_issues: list) -> None:
    hits = [i for i in drf_issues if i.rule_id == "PY106"]
    assert len(hits) == 1
    d = payload(hits[0])
    assert d["source"]["kind"] == "http-body" and d["source"]["name"] == "cmd"
    assert d["framework"]["route"]["methods"] == ["POST"]


# ---- negative / determinism ---------------------------------------------------------------------------

def test_request_parameter_of_a_function_outside_any_django_module_is_not_a_request() -> None:
    src = (
        "import os\n\n\n"
        "def parse(request):\n"
        "    os.system(request.COOKIES.get('x'))\n"
        "    os.system(request.META['x'])\n"
    )
    hits = scan_files({"plain_parse.py": src, "other.py": "import django\n"})
    assert [i for i in hits if i.rule_id == "PY103" and i.line_number == 5] == []


def test_request_attributes_that_are_not_input_never_taint() -> None:
    src = (
        "import os\n"
        "from django.http import HttpResponse\n\n\n"
        "def view(request):\n"
        "    os.system(request.method)\n"
        "    os.system(request.user.username)\n"
        "    os.system(str(request.session.get('k')))\n"
        "    os.system(request.path)\n"
        "    return HttpResponse('x')\n"
    )
    assert scan_files({"views.py": src}) == []


@pytest.mark.parametrize("name", ["django", "drf"])
def test_issue_set_is_deterministic(name: str) -> None:
    runs = {tuple(sorted((i.file_path, i.rule_id, i.line_number) for i in scan_group(name))) for _ in range(4)}
    assert len(runs) == 1
