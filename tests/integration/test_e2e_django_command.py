"""End to end: Django / DRF fixtures through ``VerificationEngine`` + ``LocalSandbox`` (command-injection family).

Real adapter, real static discovery, real generated settings override + build-time ``migrate`` +
``runserver``, real LibCST instrumentation and probe, real oracle.  Nothing leaves loopback; the injected
action only writes a marker file in the per-run canary directory.

Positive fixtures must come out ``verified`` with a matched sink, this run's canary in the dangerous
argument and passing negative + legitimate controls; the safe fixture (sanitised, argv, allowlisted,
integer-cast, reflecting error page, never-reached sink) must never verify.  Routes that need a required
sibling input (form ``count``) or an allowlisted JSON value (``mode == "scan"``) are still reached.
"""
from __future__ import annotations

import ast
import shutil
import textwrap
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

import pytest

from pyspector.findings.model import (
    ArgumentInfo,
    EntryContext,
    FindingDescriptor,
    InputSpec,
    Location,
    SinkInfo,
    SourceInfo,
)
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.models import VerificationResult
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "django"

pytest.importorskip("django")
pytest.importorskip("rest_framework")

SINK_CALLS = ("os.system", "subprocess.run", "subprocess.call", "subprocess.Popen")


def descriptor_for(root: Path, rel: str, marker: str, kind: str, name: str, index: int) -> FindingDescriptor:
    """A causal command-injection descriptor for the sink call on the line carrying ``marker``."""
    lines = (root / rel).read_text().splitlines()
    line = next(i for i, text in enumerate(lines, 1) if marker in text)
    tree = ast.parse("\n".join(lines))
    call = next(n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line
                and ast.unparse(n.func) in SINK_CALLS)
    function = next((f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                     and f.lineno <= line <= (f.end_lineno or f.lineno)), None)
    location = kind.replace("http-", "")
    return FindingDescriptor(
        finding_id="pys1-%016x" % index, fingerprint="f" * 40, rule_id="PY103", family="command-injection",
        sink_family="os-system", classification="causal", verifier="command",
        sink=SinkInfo(call=ast.unparse(call.func), location=Location(file=rel, line=line),
                      argument=ArgumentInfo(index=0, expression=ast.unparse(call.args[0])), function=function),
        file_path=rel, line_number=line, code=lines[line - 1].strip(), request_encoding=location,
        source=SourceInfo(expression=name, kind=kind, name=name),
        required_inputs=[InputSpec(name=name, location=location, role="tainted", required=True)],
        entry=EntryContext(framework="django"))


def make_engine(root: Path, max_attempts: int = 2) -> VerificationEngine:
    options = VerifyOptions(
        runtime="local", install_deps=False, oracle_wait_s=1.5, max_attempts=max_attempts,
        limits=ResourceLimits(build_timeout_s=120, start_timeout_s=90, request_timeout_s=20))
    return VerificationEngine(root, options)


Case = Tuple[str, str, str, str]          # rel, marker, source kind, source name


def run_cases(root: Path, cases: Dict[str, Case], max_attempts: int = 2) -> Dict[str, VerificationResult]:
    descriptors = {key: descriptor_for(root, rel, marker, kind, name, i + 1)
                   for i, (key, (rel, marker, kind, name)) in enumerate(cases.items())}
    results = make_engine(root, max_attempts).verify(list(descriptors.values()))
    return {key: results[d.finding_id] for key, d in descriptors.items()}


@pytest.fixture(scope="module")
def disposable() -> Iterator[None]:
    mp = pytest.MonkeyPatch()
    mp.setenv("PYSPECTOR_DISPOSABLE", "1")        # the local sandbox refuses to run repository code otherwise
    yield
    mp.undo()


def copy_fixture(factory: pytest.TempPathFactory, name: str) -> Path:
    dest = factory.mktemp("django-e2e") / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def assert_verified(result: VerificationResult, sink_call: str = "os.system") -> None:
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.framework == "django" and result.runtime == "local"
    obs = result.sink_observation
    assert obs is not None and obs.matched_planned_sink and obs.carries_canary and obs.call == sink_call
    assert any(c.kind == "negative" and c.passed for c in result.controls)
    assert any(c.kind == "legitimate" and c.passed for c in result.controls)
    assert result.plan is not None and result.plan.verifier == "command"
    assert result.reproduction is not None and result.reproduction.requests


# --------------------------------------------------------------------------------------------
# positive fixtures
# --------------------------------------------------------------------------------------------

BASIC_CASES: Dict[str, Case] = {
    "query": ("shop/views.py", "VULN:ping", "http-query", "host"),
    "path": ("shop/views.py", "VULN:lookup", "http-path", "name"),
    "form": ("shop/views.py", "VULN:form", "http-form", "host"),
    "json": ("shop/views.py", "VULN:json", "http-json", "host"),
    "header": ("shop/views.py", "VULN:header", "http-header", "X-Trace-Target"),
    "safe": ("shop/views.py", "SAFE:basic", "http-query", "host"),
}
BASIC_VULNERABLE = sorted(k for k in BASIC_CASES if k != "safe")


@pytest.fixture(scope="module")
def basic(disposable, tmp_path_factory) -> Dict[str, VerificationResult]:
    return run_cases(copy_fixture(tmp_path_factory, "cmd_basic"), BASIC_CASES)


@pytest.mark.parametrize("key", BASIC_VULNERABLE)
def test_basic_project_every_input_location_is_verified(basic, key: str):
    assert_verified(basic[key], "subprocess.run" if key == "json" else "os.system")


def test_basic_project_sanitised_route_is_not_verified(basic):
    assert basic["safe"].outcome == "not-reproduced" and not basic["safe"].is_verified()
    assert basic["safe"].attempts and basic["safe"].attempts[0].status == 200       # reached, but shlex.quote holds


def test_basic_project_requests_carry_required_siblings_and_valid_values(basic):
    form = basic["form"].reproduction.requests[0]
    assert form.method == "POST" and form.path == "/shop/run/" and form.encoding == "form"
    assert form.form is not None and form.form["count"] == ["1"]          # required int sibling of the tainted host
    assert "canary" in form.form["host"][0]
    js = basic["json"].reproduction.requests[0]
    assert js.method == "POST" and js.path == "/shop/scan/" and js.encoding == "json"
    assert js.json["mode"] == "scan"                                      # the handler's allowlisted sibling literal
    path = basic["path"].reproduction.requests[0]
    assert path.path.startswith("/shop/lookup/") and path.encoding == "path"
    header = basic["header"].reproduction.requests[0]
    assert header.encoding == "header" and "X-Trace-Target" in header.headers
    query = basic["query"].reproduction.requests[0]
    assert query.path == "/shop/ping/" and query.query["host"][0].startswith("localhost")


PACKAGE_CASES: Dict[str, Case] = {
    "viewset-action": ("api/views.py", "VULN:viewset-action", "http-json", "host"),
    "model-viewset-hook": ("api/views.py", "VULN:model-viewset-hook", "http-json", "command"),
    "apiview": ("api/views.py", "VULN:apiview-post", "http-json", "host"),
    "api-view-path": ("api/views.py", "VULN:api-view-path", "http-path", "token"),
    "nested": ("api/views.py", "VULN:nested-post", "http-json", "host"),
    "formview-hook": ("accounts/views.py", "VULN:formview-hook", "http-form", "host"),
    "re-path": ("accounts/views.py", "VULN:legacy-re-path", "http-query", "target"),
    "safe-apiview": ("api/views.py", "SAFE:apiview-post", "http-json", "host"),
}


@pytest.fixture(scope="module")
def package(disposable, tmp_path_factory) -> Dict[str, VerificationResult]:
    return run_cases(copy_fixture(tmp_path_factory, "cmd_package"), PACKAGE_CASES)


@pytest.mark.parametrize("key", sorted(k for k in PACKAGE_CASES if not k.startswith("safe")))
def test_package_with_subrouters_viewsets_and_forms_is_verified(package, key: str):
    assert_verified(package[key])


def test_package_sanitised_route_is_not_verified(package):
    assert package["safe-apiview"].outcome == "not-reproduced" and not package["safe-apiview"].is_verified()


def test_package_requests_satisfy_serializer_and_form_validation(package):
    action = package["viewset-action"].reproduction.requests[0]
    assert action.method == "POST" and action.path == "/api/v1/tools/1/run/" and action.encoding == "json"
    assert action.json["count"] == 1 and action.json["level"] == "fast"            # serializer-valid siblings
    assert action.json["contact"] == "user@example.com" and "label" not in action.json
    hook = package["model-viewset-hook"].reproduction.requests[0]
    assert (hook.method, hook.path) == ("POST", "/api/v1/jobs/")                   # the create action, not list
    form = package["formview-hook"].reproduction.requests[0]
    assert form.path == "/accounts/tools/1/exec/" and form.form["mode"] == ["fast"]
    legacy = package["re-path"].reproduction.requests[0]
    assert legacy.path == "/legacy/aaa/run/"                                       # sample matching [a-z]{3}


FACTORY_CASES: Dict[str, Case] = {
    "cbv": ("tools/views.py", "VULN:cbv-post", "http-form", "host"),
    "helper": ("tools/runner.py", "VULN:helper", "http-query", "target"),
    "safe": ("tools/views.py", "SAFE:cbv-post", "http-form", "host"),
}


def test_factory_project_with_split_settings_class_views_and_helper_module(disposable, tmp_path_factory):
    results = run_cases(copy_fixture(tmp_path_factory, "cmd_factory"), FACTORY_CASES)
    assert_verified(results["cbv"], "subprocess.call")
    assert_verified(results["helper"])
    assert results["helper"].reproduction.requests[0].path == "/tools/status/"      # reached through the view
    assert results["safe"].outcome == "not-reproduced" and not results["safe"].is_verified()


def test_single_file_project_started_by_the_generated_launcher(disposable, tmp_path_factory):
    results = run_cases(copy_fixture(tmp_path_factory, "cmd_single_file"),
                        {"single": ("app.py", "VULN:single", "http-query", "host"),
                         "safe": ("app.py", "SAFE:single", "http-query", "host")})
    assert_verified(results["single"])
    assert results["safe"].outcome == "not-reproduced" and not results["safe"].is_verified()


def test_project_in_a_subdirectory_is_launched_from_its_own_directory(disposable, tmp_path_factory):
    base = tmp_path_factory.mktemp("django-e2e-nested")
    shutil.copytree(FIXTURES / "cmd_basic", base / "server")
    (base / "server" / "requirements.txt").rename(base / "requirements.txt")
    d = descriptor_for(base, "server/shop/views.py", "VULN:form", "http-form", "host", 1)
    result = make_engine(base).verify([d])[d.finding_id]
    assert_verified(result)
    assert result.reproduction.requests[0].path == "/shop/run/"


# --------------------------------------------------------------------------------------------
# negative fixtures: nothing may verify
# --------------------------------------------------------------------------------------------

SAFE_CASES: Dict[str, Case] = {
    "shlex": ("shop/views.py", "SAFE:shlex", "http-query", "host"),
    "argv": ("shop/views.py", "SAFE:argv", "http-query", "host"),
    "allowlist": ("shop/views.py", "SAFE:allowlist", "http-query", "host"),
    "intcast": ("shop/views.py", "SAFE:intcast", "http-query", "count"),
    "reflect": ("shop/views.py", "SAFE:reflect", "http-query", "host"),
    "gated": ("shop/views.py", "SAFE:gated", "http-query", "host"),
}


@pytest.fixture(scope="module")
def safe(disposable, tmp_path_factory) -> Dict[str, VerificationResult]:
    return run_cases(copy_fixture(tmp_path_factory, "safe_app"), SAFE_CASES, max_attempts=1)


@pytest.mark.parametrize("key", sorted(SAFE_CASES))
def test_safe_variants_are_never_verified(safe, key: str):
    result = safe[key]
    assert result.outcome in ("not-reproduced", "skipped"), result.reason
    assert not result.is_verified()
    assert result.sink_observation is None or not (result.sink_observation.matched_planned_sink
                                                  and result.sink_observation.carries_canary)


def test_safe_variants_were_actually_exercised(safe):
    """A 'not verified' outcome must come from real requests that reached the app, not from a failed start."""
    assert safe["shlex"].attempts and safe["shlex"].attempts[0].status == 200
    assert safe["allowlist"].attempts and safe["allowlist"].attempts[0].status == 400      # the guard rejected the payload
    assert safe["reflect"].attempts and safe["reflect"].attempts[0].status == 500          # error page echoing the payload
    assert safe["gated"].attempts and safe["gated"].attempts[0].status == 200              # DEBUG forced off: branch dead
    assert safe["intcast"].outcome == "skipped" and not safe["intcast"].attempts            # int(): cannot carry a payload
    assert safe["argv"].outcome == "skipped"                                               # no harmless argv gadget: not guessed


# --------------------------------------------------------------------------------------------
# infrastructure outcomes are never security results
# --------------------------------------------------------------------------------------------

def test_external_database_is_reported_without_starting_the_app(disposable, tmp_path):
    root = tmp_path / "pg"
    (root / "proj").mkdir(parents=True)
    (root / "app").mkdir()
    (root / "requirements.txt").write_text("django\npsycopg2-binary\n")
    (root / "manage.py").write_text("import django\n")
    (root / "proj" / "__init__.py").write_text("")
    (root / "app" / "__init__.py").write_text("")
    (root / "proj" / "settings.py").write_text(textwrap.dedent('''
        SECRET_KEY = "k"
        INSTALLED_APPS = ["app"]
        ROOT_URLCONF = "proj.urls"
        DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "x", "HOST": "db"}}
    '''))
    (root / "proj" / "urls.py").write_text("from django.urls import path\nfrom app import views\n"
                                           "urlpatterns = [path('p/', views.p)]\n")
    (root / "app" / "views.py").write_text(textwrap.dedent('''
        import os
        from django.http import HttpResponse


        def p(request):
            os.system("echo " + request.GET["host"])  # VULN:pg
            return HttpResponse("x")
    '''))
    d = descriptor_for(root, "app/views.py", "VULN:pg", "http-query", "host", 1)
    result = make_engine(root).verify([d])[d.finding_id]
    assert result.outcome == "inconclusive" and result.reason == "needs-external-database"
    assert result.framework == "django" and not result.is_verified()


def test_broken_project_is_inconclusive_not_a_security_result(disposable, tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "cmd_basic")
    (root / "mysite" / "settings.py").write_text("raise RuntimeError('settings cannot be imported')\n")
    d = descriptor_for(root, "shop/views.py", "VULN:ping", "http-query", "host", 1)
    result = make_engine(root).verify([d])[d.finding_id]
    assert result.outcome == "inconclusive" and not result.is_verified()
    assert result.reason
