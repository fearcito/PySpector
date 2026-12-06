"""Superset discipline for the request-source model of the Rust core.

The earlier work package pinned the exact issue sets of the purpose-built fixtures
(``test_rust_semantics_regression.py``).  Modelling more request sources must only ADD findings:

* every ``(file, rule, line)`` of those pinned sets is still reported (never fewer, never displaced);
* every addition starts at one of the newly modelled sources (a read off the request object that the
  rules did not know, or a URL variable of a resolved handler) and is listed here exactly;
* findings that the rules produced themselves keep their payload, and what the model adds is held to a
  stricter standard (sanitizers, numeric coercions);
* the model does not leak into non-handler code.
"""
from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

import pytest

from test_rust_sources_support import FIXTURES, payload, read_fixture, scan_files

Key = Tuple[str, str, int]

# The exact issue sets that ``test_rust_semantics_regression.py`` pinned for the older fixtures before the
# request-source model existed (the Rust core's work package F2), copied here as data so this file keeps its
# meaning when that file is brought up to date with the additions listed below.
OLD_GROUPS: Dict[str, List[str]] = {
    "flask": ["flask_app.py"],
    "fastapi": ["fastapi_app.py"],
    "aiohttp": ["aiohttp_app.py"],
    "django": ["django_views.py", "django_cbv.py", "drf_views.py", "django_urls.py"],
}

EXPECTED: Dict[str, Set[Tuple[str, str, int]]] = {
    "flask": {
        ("flask_app.py", "PY103", 29), ("flask_app.py", "PY102", 36), ("flask_app.py", "PY001", 43),
        ("flask_app.py", "PY305", 49), ("flask_app.py", "SSTI001", 56), ("flask_app.py", "PY002", 62),
        ("flask_app.py", "PY107", 68), ("flask_app.py", "PY101", 76), ("flask_app.py", "OPEN1149", 83),
        ("flask_app.py", "SSRF_001", 90), ("flask_app.py", "SSRF_001", 96),
        ("flask_app.py", "OPEN_REDIRECT001", 102), ("flask_app.py", "PY105", 108),
        ("flask_app.py", "LOG741", 114), ("flask_app.py", "GETATTR828", 121),
        ("flask_app.py", "SETATTR831", 127), ("flask_app.py", "FORMAT864", 134),
        ("flask_app.py", "PY103", 139), ("flask_app.py", "PY103", 146), ("flask_app.py", "PY103", 152),
        ("flask_app.py", "PY102", 159), ("flask_app.py", "PY103", 164),
        ("flask_app.py", "PLAIN_PWD001", 170), ("flask_app.py", "PY103", 180),
    },
    "fastapi": {
        ("fastapi_app.py", "PY103", 40), ("fastapi_app.py", "PY103", 46), ("fastapi_app.py", "PY102", 52),
        ("fastapi_app.py", "PY001", 59), ("fastapi_app.py", "SSRF_001", 71),
        ("fastapi_app.py", "LOG741", 81), ("fastapi_app.py", "GETATTR828", 87),
        ("fastapi_app.py", "PLAIN_PWD001", 92), ("fastapi_app.py", "PY103", 97),
        ("fastapi_app.py", "PY002", 103), ("fastapi_app.py", "PY107", 108),
        ("fastapi_app.py", "PY103", 113), ("fastapi_app.py", "PY001", 124),
        ("fastapi_app.py", "PY305", 129),
    },
    "aiohttp": {
        ("aiohttp_app.py", "PY103", 19), ("aiohttp_app.py", "PY102", 27), ("aiohttp_app.py", "PY103", 34),
        ("aiohttp_app.py", "PY001", 41), ("aiohttp_app.py", "PY002", 61), ("aiohttp_app.py", "PY103", 83),
    },
    "django": {
        ("django_cbv.py", "PY103", 18), ("django_cbv.py", "PY102", 23), ("django_cbv.py", "PY103", 30),
        ("django_cbv.py", "PY001", 40),
        ("django_views.py", "PY103", 25), ("django_views.py", "PY102", 32),
        ("django_views.py", "PY001", 39), ("django_views.py", "PY305", 46),
        ("django_views.py", "PY105", 52), ("django_views.py", "PY002", 57),
        ("django_views.py", "PY107", 62), ("django_views.py", "PY101", 69),
        ("django_views.py", "OPEN1149", 76), ("django_views.py", "SSRF_001", 82),
        ("django_views.py", "OPEN_REDIRECT001", 87), ("django_views.py", "OPEN_REDIRECT001", 92),
        ("django_views.py", "LOG741", 97), ("django_views.py", "GETATTR828", 103),
        ("django_views.py", "PLAIN_PWD001", 108), ("django_views.py", "PATH813", 135),
        ("drf_views.py", "PY103", 22), ("drf_views.py", "PY001", 35), ("drf_views.py", "PY103", 43),
        ("drf_views.py", "PY106", 49), ("drf_views.py", "PY103", 57),
    },
}



def scan_old_group(group: str) -> list:
    return scan_files({name: (FIXTURES / name).read_text(encoding="utf-8") for name in OLD_GROUPS[group]})


@pytest.fixture(scope="module")
def old_scans() -> Dict[str, list]:
    return {g: scan_old_group(g) for g in OLD_GROUPS}


#: What the request-source model adds to the pinned fixtures: (file, rule, line) -> (source kind, source name).
#: (`by_slug(request, slug)` at django_views.py:112 is NOT added: its routes constrain `slug` to a slug converter /
#: `[\w-]+`, an alphabet that cannot carry a payload.)
ADDITIONS: Dict[str, Dict[Key, Tuple[str, str]]] = {
    "flask": {},
    "fastapi": {},
    "aiohttp": {
        ("aiohttp_app.py", "PY103", 48): ("http-query", "host"),      # web.View: self.request.query.get
        ("aiohttp_app.py", "LOG741", 71): ("http-header", "X-User"),  # request.headers.get
        ("aiohttp_app.py", "PY103", 77): ("http-cookie", "job"),      # request.cookies.get
    },
    "django": {
        ("django_views.py", "PY103", 118): ("http-cookie", "theme"),          # request.COOKIES.get
        ("django_views.py", "PY103", 124): ("http-header", "HTTP_USER_AGENT"),  # request.META.get
        ("drf_views.py", "PY103", 26): ("http-path", "scan_id"),              # APIView registered under a path with a variable
        ("drf_views.py", "PY103", 63): ("http-path", "name"),                 # @api_view URL variable
    },
}

#: Look-alikes of the pinned fixtures that stay silent (``test_rust_semantics_regression.NOT_REPORTED`` minus
#: the three that are now reported on purpose: aiohttp cookies, Django COOKIES and META reads).
STILL_SILENT = [
    ("flask", "flask_app.py", "return str(len(word))"),
    ("fastapi", "fastapi_app.py", "return RedirectResponse(next_url)"),
    ("fastapi", "fastapi_app.py", "resp = await client.get(url)"),
    ("django", "django_views.py", "return HttpResponse(str(len(word)))"),
    ("aiohttp", "aiohttp_app.py", "raise web.HTTPFound(target)"),
]

OLD_RULE_SPELLINGS = re.compile(r"request\.(args|form|GET|POST)\b|request\.get\(")


@pytest.mark.parametrize("group", sorted(OLD_GROUPS))
def test_every_previously_reported_finding_is_still_reported(old_scans: Dict[str, list], group: str) -> None:
    found = {(i.file_path, i.rule_id, i.line_number) for i in old_scans[group]}
    missing = sorted(EXPECTED[group] - found)
    assert not missing, f"{group}: findings of the pinned set disappeared: {missing}"


@pytest.mark.parametrize("group", sorted(OLD_GROUPS))
def test_additions_are_exactly_the_listed_ones(old_scans: Dict[str, list], group: str) -> None:
    found = {(i.file_path, i.rule_id, i.line_number) for i in old_scans[group]}
    extra = found - EXPECTED[group]
    assert extra == set(ADDITIONS[group]), f"{group}: unexpected={sorted(extra - set(ADDITIONS[group]))} gone={sorted(set(ADDITIONS[group]) - extra)}"


@pytest.mark.parametrize("group", sorted(OLD_GROUPS))
def test_every_addition_starts_at_a_newly_modelled_source(old_scans: Dict[str, list], group: str) -> None:
    for i in old_scans[group]:
        key = (i.file_path, i.rule_id, i.line_number)
        if key not in ADDITIONS[group]:
            continue
        src = payload(i)["source"]
        assert src is not None, key
        assert (src["kind"], src["name"]) == ADDITIONS[group][key], key
        assert src["kind"].startswith("http-")
        assert not OLD_RULE_SPELLINGS.search(src["expression"] or ""), (key, src["expression"])


@pytest.mark.parametrize("group,name,text", STILL_SILENT)
def test_pinned_negative_cases_stay_silent(old_scans: Dict[str, list], group: str, name: str, text: str) -> None:
    lines = read_fixture(name).splitlines()
    numbers = [no for no, line in enumerate(lines, start=1) if line.strip() == text]
    assert len(numbers) == 1, f"fixture drifted: {text!r} found on lines {numbers}"
    assert (name, numbers[0]) not in {(i.file_path, i.line_number) for i in old_scans[group]}


def test_three_formerly_silent_request_reads_are_now_reported(old_scans: Dict[str, list]) -> None:
    # the F2 fixtures documented these as "request sources the rules do not know"
    def line_of(name: str, text: str) -> int:
        return [n for n, l in enumerate(read_fixture(name).splitlines(), start=1) if l.strip() == text][0]

    reported_lines = {(i.file_path, i.line_number) for g in old_scans.values() for i in g}
    assert ("aiohttp_app.py", line_of("aiohttp_app.py", "os.system(value)")) in reported_lines
    assert ("django_views.py", line_of("django_views.py", 'os.system("echo " + theme)')) in reported_lines
    assert ("django_views.py", line_of("django_views.py", 'os.system("echo " + ua)')) in reported_lines


@pytest.mark.parametrize("group", sorted(OLD_GROUPS))
def test_pinned_fixtures_stay_deterministic(group: str) -> None:
    runs = {tuple(sorted((i.file_path, i.rule_id, i.line_number) for i in scan_old_group(group))) for _ in range(4)}
    assert len(runs) == 1


def test_every_issue_still_carries_parseable_semantic_json(old_scans: Dict[str, list]) -> None:
    for issues in old_scans.values():
        for i in issues:
            assert payload(i)["v"] == 1


# ---- findings the rules produced keep their identity and payload ------------------------------------------

def test_a_finding_of_the_rules_is_never_displaced_by_an_additive_one() -> None:
    # `subprocess.run(..., shell=True)` is an AST rule (PY106); the request model also finds the taint flow
    # into the sink (PY102 would outrank it by severity). PY106 must stay, enriched with the source.
    src = (
        "import subprocess\n"
        "from flask import Flask, request\n\n"
        "app = Flask(__name__)\n\n\n"
        "@app.route('/x')\n"
        "def view():\n"
        "    cmd = request.cookies.get('cmd')\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    return 'ok'\n"
    )
    hits = scan_files({"displace.py": src})
    assert [(i.rule_id, i.line_number) for i in hits] == [("PY106", 10)]
    d = payload(hits[0])
    assert d["source"]["kind"] == "http-cookie" and d["source"]["name"] == "cmd"
    assert d["kind"] == "taint"


def test_rule_defined_source_wins_the_explanation_over_the_request_model() -> None:
    # both a rule source (`request.GET.get`) and a model source (`request.COOKIES.get`) reach the sink:
    # the payload keeps naming the rule-defined one
    src = (
        "import os\n"
        "from django.http import HttpResponse\n\n\n"
        "def view(request):\n"
        "    mode = request.GET.get('mode')\n"
        "    who = request.COOKIES.get('who')\n"
        "    os.system('run ' + who + ' ' + mode)\n"
        "    return HttpResponse('ok')\n"
    )
    hits = scan_files({"views.py": src})
    assert [(i.rule_id, i.line_number) for i in hits] == [("PY103", 8)]
    assert payload(hits[0])["source"]["name"] == "mode"


# ---- the model is held to a stricter standard than the established name-based rules ----------------------------

def test_inline_sanitizers_and_coercions_neutralise_model_reads() -> None:
    src = (
        "import html\n"
        "import os\n"
        "import shlex\n"
        "from flask import Flask, request\n\n"
        "app = Flask(__name__)\n\n\n"
        "@app.route('/a')\n"
        "def a():\n"
        "    os.system('echo ' + shlex.quote(request.cookies.get('x', '')))\n"
        "    return 'ok'\n\n\n"
        "@app.route('/b')\n"
        "def b():\n"
        "    os.system('sleep ' + str(int(request.cookies.get('n', '1'))))\n"
        "    return 'ok'\n\n\n"
        "@app.route('/c')\n"
        "def c():\n"
        "    os.system('echo ' + request.cookies.get('x', ''))\n"
        "    return 'ok'\n"
    )
    hits = scan_files({"neutralised.py": src})
    assert [(i.rule_id, i.line_number) for i in hits] == [("PY103", 23)]


def test_shlex_quote_does_not_neutralise_a_path_sink() -> None:
    # shlex.quote only protects the shell: a quoted value still reaches `open` as a path
    src = (
        "import shlex\n"
        "from flask import Flask, request\n\n"
        "app = Flask(__name__)\n\n\n"
        "@app.route('/a')\n"
        "def a():\n"
        "    with open('/srv/' + shlex.quote(request.cookies.get('name', ''))) as fh:\n"
        "        return fh.read()\n"
    )
    assert [(i.rule_id, i.line_number) for i in scan_files({"pathsink.py": src})] == [("OPEN1149", 9)]


# ---- scale ---------------------------------------------------------------------------------------------------

def test_request_handlers_are_analysed_in_projects_above_the_large_codebase_threshold() -> None:
    # above 5000 functions the engine only analyses files that mention a taint marker; a module that only
    # reads `request.cookies` / `request.query_params` must still count
    big = "".join(f"def f{i}():\n    return {i}\n\n" for i in range(5200))
    app = (
        "import os\n"
        "from flask import Flask, request\n\n"
        "app = Flask(__name__)\n\n\n"
        "@app.route('/x')\n"
        "def view():\n"
        "    os.system(request.cookies.get('x'))\n"
        "    return 'ok'\n"
    )
    starlette = (
        "import os\n"
        "from starlette.routing import Route\n\n\n"
        "async def endpoint(request):\n"
        "    os.system(request.query_params['x'])\n\n\n"
        "routes = [Route('/y', endpoint)]\n"
    )
    hits = scan_files({"bulk/big.py": big, "web/app.py": app, "web/star.py": starlette})
    assert sorted((i.file_path, i.rule_id, i.line_number) for i in hits) == [("web/app.py", "PY103", 9), ("web/star.py", "PY103", 6)]


def test_projects_without_a_web_framework_never_see_the_request_model() -> None:
    src = (
        "import os\n\n\n"
        "def run(request):\n"
        "    os.system(request.cookies.get('x'))\n"
        "    os.system(request.query['y'])\n"
    )
    assert scan_files({"cli_tool.py": src}) == []


def test_large_project_keeps_the_established_file_filter() -> None:
    # Above 5000 functions the engine skips files without a taint marker. The request model makes
    # framework modules that mention `request` eligible for analysis, but only to report what the model
    # adds: a flow from an established source (here `yaml.load` stored on `self`) in such a module must
    # stay unreported exactly as before, while the same code in a small project is reported.
    svc = (
        "import os\n"
        "import yaml\n"
        "from flask import Flask  # a framework module that talks about the request\n\n\n"
        "class Reader:\n"
        "    def load(self, stream):\n"
        "        data = yaml.load(stream, Loader=yaml.SafeLoader)\n"
        "        self.field = data\n\n"
        "    def use(self):\n"
        "        os.system(self.field)\n"
    )
    small = scan_files({"svc.py": svc})
    assert ("PY103", 12) in {(i.rule_id, i.line_number) for i in small}
    big = "".join(f"def f{i}():\n    return {i}\n\n" for i in range(5200))
    large = scan_files({"bulk/big.py": big, "svc.py": svc})
    assert ("PY103", 12) not in {(i.rule_id, i.line_number) for i in large if i.file_path == "svc.py"}
