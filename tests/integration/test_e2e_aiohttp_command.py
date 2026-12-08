"""End to end: aiohttp adapter + VerificationEngine + LocalSandbox + real instrumentation + command verifier.

Positive fixtures must come out ``verified`` with passing negative/legitimate controls and a sink
observation bound to the planned file/line carrying this run's canary; safe fixtures must NOT.  Nothing
here touches the network beyond loopback; the harmless payload only writes a marker file into the per-run
canary directory.  Needs ``aiohttp`` in the interpreter (the local sandbox runs the project with it).
"""
from __future__ import annotations

import ast
import json
import shutil
import warnings
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

pytest.importorskip("aiohttp")

from pyspector.findings import enrich
from pyspector.findings.model import (
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, SinkInfo, SourceInfo)
from pyspector.verify.adapters.aiohttp import ADAPTER
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.models import VerificationResult
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "aiohttp"


@pytest.fixture(autouse=True)
def disposable(monkeypatch):
    """The local sandbox refuses to run repository code unless the environment is declared disposable."""
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def project(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def functions(tree: ast.Module) -> Dict[str, ast.AST]:
    out: Dict[str, ast.AST] = {}

    def visit(body, prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out[prefix + node.name] = node
                visit(node.body, prefix + node.name + ".")
            elif isinstance(node, ast.ClassDef):
                visit(node.body, prefix + node.name + ".")

    visit(tree.body, "")
    return out


_COUNTER = [0]


def make_descriptor(root: Path, rel: str, function: str, call: str, kind: str, name: Optional[str],
                    location: str = "query", expression: str = "") -> FindingDescriptor:
    """A descriptor built from the AST of the fixture (what the Rust core would report for it)."""
    source = (root / rel).read_text()
    tree = ast.parse(source)
    func = functions(tree)[function]
    target = None
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and ast.get_source_segment(source, node.func) == call:
            target = node
            break
    assert target is not None, "no %s call in %s" % (call, function)
    _COUNTER[0] += 1
    lines = source.splitlines()
    return FindingDescriptor(
        finding_id="pys1-%016d" % _COUNTER[0], fingerprint="f" * 40, rule_id="PY103", family="command-injection",
        sink_family="os-system", classification="causal", verifier="command", file_path=rel,
        line_number=target.lineno, code=lines[target.lineno - 1].strip(),
        sink=SinkInfo(call=call, location=Location(file=rel, line=target.lineno, col=target.col_offset,
                                                   end_line=target.end_lineno, end_col=target.end_col_offset),
                      argument=ArgumentInfo(index=0, expression=ast.get_source_segment(source, target.args[0])),
                      function=function),
        flow_shape="concat",
        request_encoding={"http-query": "query", "http-form": "form", "http-json": "json",
                          "http-path": "path"}.get(kind, "unknown"),
        source=SourceInfo(expression=expression or (name or ""), kind=kind, name=name),
        required_inputs=[InputSpec(name=name, location=location, role="tainted", required=True)] if name else [],
        entry=EntryContext(framework="aiohttp"))


def engine_for(root: Path, **kwargs) -> VerificationEngine:
    options = VerifyOptions(runtime="local", install_deps=False, oracle_wait_s=1.0, max_attempts=5,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=40, request_timeout_s=10),
                            **kwargs)
    return VerificationEngine(root, options, adapters=[ADAPTER])


def verify(root: Path, descriptors: List[FindingDescriptor]) -> Dict[str, VerificationResult]:
    return engine_for(root).verify(descriptors)


def assert_proven(r: VerificationResult) -> None:
    assert r.outcome == "verified", "%s: %s" % (r.outcome, r.reason)
    assert r.is_verified() and not r.proof_errors()
    assert r.framework == "aiohttp" and r.plan is not None and r.plan.verifier == "command"
    assert r.sink_observation is not None
    assert r.sink_observation.matched_planned_sink and r.sink_observation.carries_canary
    assert any(c.kind == "negative" and c.passed for c in r.controls)
    assert any(c.kind == "legitimate" and c.passed for c in r.controls)
    assert r.reproduction is not None and r.reproduction.requests


def assert_not_verified(r: VerificationResult) -> None:
    assert r.outcome != "verified" and not r.is_verified()
    assert r.sink_observation is None or not (r.sink_observation.matched_planned_sink
                                              and r.sink_observation.carries_canary
                                              and r.outcome == "verified")


# --------------------------------------------------------------------------------------------
# positive: single file, route tables, JSON / form / path / class based views
# --------------------------------------------------------------------------------------------

def test_single_file_app_is_verified_with_controls_and_matched_sink(tmp_path: Path):
    root = project(tmp_path, "cmd_basic")
    d = make_descriptor(root, "app.py", "ping", "os.system", "http-query", "host")
    r = verify(root, [d])[d.finding_id]
    assert_proven(r)
    assert r.plan.request.path == "/ping" and r.plan.request.method == "GET"
    assert r.sink_observation.file == "app.py" and r.sink_observation.line == d.sink.location.line


def test_registry_detection_picks_the_aiohttp_adapter(tmp_path: Path):
    """Without an explicit adapter list the engine finds the adapter through the registry."""
    root = project(tmp_path, "cmd_basic")
    d = make_descriptor(root, "app.py", "ping", "os.system", "http-query", "host")
    options = VerifyOptions(runtime="local", install_deps=False, oracle_wait_s=1.0, max_attempts=5,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=40, request_timeout_s=10))
    r = VerificationEngine(root, options).verify([d])[d.finding_id]
    assert_proven(r)


def test_route_table_app_reaches_json_form_path_and_view_handlers(tmp_path: Path):
    root = project(tmp_path, "cmd_routetable")
    cases = [
        ("convert", "os.system", "http-json", "name"),                 # JSON body, optional sibling omitted
        ("create_job", "asyncio.create_subprocess_shell", "http-form", "command"),   # form + allow-listed sibling
        ("show_file", "subprocess.call", "http-path", "name"),         # dynamic resource {name}
        ("TaskView.get", "os.system", "http-query", "tag"),            # class based view, GET
        ("TaskView.post", "os.system", "http-json", "title"),          # class based view, POST JSON
    ]
    descriptors = [make_descriptor(root, "app.py", fn, call, kind, name,
                                   location={"http-json": "json", "http-form": "form", "http-path": "path"}.get(kind, "query"))
                   for fn, call, kind, name in cases]
    results = verify(root, descriptors)
    for d in descriptors:
        assert_proven(results[d.finding_id])
    by_fn = {d.sink.function: results[d.finding_id] for d in descriptors}
    assert by_fn["convert"].plan.request.json is not None and "name" in by_fn["convert"].plan.request.json
    jobs = by_fn["create_job"].plan.request
    assert jobs.method == "POST" and jobs.form["queue"] == ["default"] and "command" in jobs.form
    assert by_fn["show_file"].plan.request.path.startswith("/files/")
    assert by_fn["TaskView.post"].plan.request.method == "POST"


def test_sibling_header_literal_from_the_handlers_own_guard_is_supplied(tmp_path: Path):
    """``if request.headers.get("X-Debug") == "yes"`` gates the sink: the adapter reads the literal from the
    handler and sends it, so the route that needs a sibling input is still reached."""
    root = project(tmp_path, "cmd_routetable")
    d = make_descriptor(root, "app.py", "debug_run", "os.system", "http-query", "cmd")
    r = verify(root, [d])[d.finding_id]
    assert_proven(r)
    assert r.plan.request.headers.get("X-Debug") == "yes"


def test_digits_only_path_parameter_cannot_carry_the_payload(tmp_path: Path):
    """The route only matches digits, so no attacker text can reach the sink: skipped before any request (no Docker
    time spent), never verified."""
    root = project(tmp_path, "cmd_routetable")
    d = make_descriptor(root, "app.py", "show_order", "subprocess.call", "http-path", "order_id", location="path")
    r = verify(root, [d])[d.finding_id]
    assert_not_verified(r)
    assert r.outcome == "skipped" and "cannot carry a payload" in (r.reason or "")
    assert all(not a.effect_observed for a in r.attempts)


def test_nested_cross_file_subapps_are_reached(tmp_path: Path):
    root = project(tmp_path, "cmd_package")
    cases = [
        ("shop/views.py", "search", "os.system", "http-query", "q", "query", "/search"),
        ("shop/api/routes.py", "run_job", "os.system", "http-json", "job", "json", "/api/v1/run"),
        ("shop/api/tools.py", "ping", "os.system", "http-query", "host", "query", "/api/v1/tools/ping"),
    ]
    descriptors = [make_descriptor(root, rel, fn, call, kind, name, location=loc)
                   for rel, fn, call, kind, name, loc, _p in cases]
    results = verify(root, descriptors)
    for d, case in zip(descriptors, cases):
        r = results[d.finding_id]
        assert_proven(r)
        assert r.plan.request.path == case[-1]


def test_route_behind_auth_middleware_is_not_verified(tmp_path: Path):
    """401 responses are infrastructure of the app, never proof - and the unauthenticated request never
    reaches the sink."""
    root = project(tmp_path, "cmd_package")
    d = make_descriptor(root, "shop/admin.py", "exec_cmd", "subprocess.run", "http-form", "cmd", location="form")
    r = verify(root, [d])[d.finding_id]
    assert_not_verified(r)
    assert r.attempts and all(a.status == 401 for a in r.attempts)


def test_native_aiohttp_cli_launch_is_used_and_verified(tmp_path: Path):
    root = project(tmp_path, "cmd_factory")
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    assert app.launch.command[1:3] == ["-m", "aiohttp.web"]
    d = make_descriptor(root, "app.py", "convert", "os.system", "http-form", "file_name", location="form")
    r = verify(root, [d])[d.finding_id]
    assert_proven(r)
    assert r.plan.request.form is not None and "file_name" in r.plan.request.form


def test_class_based_server_and_bound_method_handlers(tmp_path: Path):
    root = project(tmp_path, "cmd_class_server")
    d1 = make_descriptor(root, "server.py", "Handlers.lookup", "os.system", "http-query", "host")
    d2 = make_descriptor(root, "views.py", "RunView.post", "os.system", "http-form", "target", location="form")
    results = verify(root, [d1, d2])
    assert_proven(results[d1.finding_id])
    assert_proven(results[d2.finding_id])
    assert results[d1.finding_id].plan.request.path == "/lookup"
    assert results[d2.finding_id].plan.request.path == "/run"


def test_application_built_inside_main_is_captured_and_verified(tmp_path: Path):
    root = project(tmp_path, "cmd_main_capture")
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    assert 'MODE = "capture"' in app.launch.extra_files["pyspector_launch.py"]
    d = make_descriptor(root, "server.py", "run", "os.system", "http-query", "name")
    r = verify(root, [d])[d.finding_id]
    assert_proven(r)


# --------------------------------------------------------------------------------------------
# negative: false-verification traps must not verify
# --------------------------------------------------------------------------------------------

def _safe(tmp_path: Path) -> Tuple[Path, Dict[str, FindingDescriptor]]:
    root = project(tmp_path, "safe_variants")
    ds = {
        "quoted": make_descriptor(root, "app.py", "quoted", "os.system", "http-query", "host"),
        "argv": make_descriptor(root, "app.py", "argv", "subprocess.run", "http-query", "host"),
        "allowlisted": make_descriptor(root, "app.py", "allowlisted", "os.system", "http-query", "host"),
        "broken": make_descriptor(root, "app.py", "broken", "os.system", "http-query", "host"),
        "gated": make_descriptor(root, "app.py", "gated", "os.system", "http-query", "host"),
        "forged": make_descriptor(root, "app.py", "forged", "os.system", "http-query", "host"),
    }
    return root, ds


def test_safe_variants_are_not_verified(tmp_path: Path):
    root, ds = _safe(tmp_path)
    results = verify(root, list(ds.values()))
    for key, d in ds.items():
        assert_not_verified(results[d.finding_id])
    # sanitised by shlex.quote: the request reaches the sink and the payload is neutralised
    quoted = results[ds["quoted"].finding_id]
    assert quoted.outcome == "not-reproduced" and quoted.attempts and all(a.status == 200 for a in quoted.attempts)
    # argv list: no shell, no plan
    assert results[ds["argv"].finding_id].outcome in ("skipped", "not-reproduced")
    # allow-list guard: the payload is rejected with a 400 that echoes it back - still not a verification
    allow = results[ds["allowlisted"].finding_id]
    assert allow.outcome == "not-reproduced" and any(a.status == 400 for a in allow.attempts)
    # a constant command plus an error page that echoes the payload (HTTP 500) is never proof
    broken = results[ds["broken"].finding_id]
    assert broken.outcome == "not-reproduced" and any(a.status == 500 for a in broken.attempts)
    # the sink is gated by application state no request can change
    gated = results[ds["gated"].finding_id]
    assert gated.outcome == "not-reproduced" and all(a.status == 200 and not a.effect_observed for a in gated.attempts)


def test_forged_marker_without_sink_binding_is_not_verified(tmp_path: Path):
    """The handler writes the oracle's marker file itself (the effect IS observed) while the planned sink only
    ever runs a constant command: without the sink binding this must not become a verification."""
    root, ds = _safe(tmp_path)
    r = verify(root, [ds["forged"]])[ds["forged"].finding_id]
    assert_not_verified(r)
    assert r.attempts and any(a.effect_observed for a in r.attempts)       # the decoy marker really appeared ...
    assert not any(a.effect_observed and a.sink_observed for a in r.attempts)   # ... without reaching the sink


def test_one_verified_and_one_safe_finding_in_the_same_application_do_not_bleed(tmp_path: Path):
    """Findings of one application share a sandbox; a verified neighbour must not verify the safe one."""
    root = project(tmp_path, "safe_variants")
    safe = make_descriptor(root, "app.py", "quoted", "os.system", "http-query", "host")
    source = (root / "app.py").read_text()
    # make the 'allowlisted' handler genuinely vulnerable by removing its guard, in the project copy
    (root / "app.py").write_text(source.replace('    if host not in ("localhost", "127.0.0.1"):\n'
                                                '        raise web.HTTPBadRequest(text="host not allowed: " + host)\n', ""))
    vulnerable = make_descriptor(root, "app.py", "allowlisted", "os.system", "http-query", "host")
    results = verify(root, [safe, vulnerable])
    assert_proven(results[vulnerable.finding_id])
    assert_not_verified(results[safe.finding_id])


def test_repeated_runs_use_fresh_canaries(tmp_path: Path):
    """Two engine runs over the same tree mint different tokens/marker paths: evidence of one run can never
    satisfy the next (a safe route stays not-reproduced, a vulnerable one is re-proved with new tokens)."""
    root = project(tmp_path, "cmd_basic")
    d = make_descriptor(root, "app.py", "ping", "os.system", "http-query", "host")
    first = engine_for(root).verify([d])[d.finding_id]
    second = engine_for(root).verify([d])[d.finding_id]
    assert_proven(first)
    assert_proven(second)
    assert first.plan.request.to_dict() != second.plan.request.to_dict()
    assert first.plan.request.query["host"] != second.plan.request.query["host"]


# --------------------------------------------------------------------------------------------
# real scanner descriptors (tolerant: the Rust core may not know aiohttp request sources yet)
# --------------------------------------------------------------------------------------------

def _scan(root: Path):
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    files = []
    for path in sorted(root.rglob("*.py")):
        code = path.read_text()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files.append({"file_path": str(path.relative_to(root)), "content": code, "ast_json": ast_json})
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
    return issues, enrich.descriptors_from_issues(issues, str(root))


def test_descriptors_from_the_real_scanner_verify_when_available(tmp_path: Path):
    root = project(tmp_path, "cmd_basic")
    issues, descriptors = _scan(root)
    causal = [d for d in descriptors if d.classification == "causal" and d.verifier == "command"
              and (d.entry.framework or "aiohttp") == "aiohttp"]
    if not causal:
        pytest.skip("the scanner reports no aiohttp taint flows for this fixture (request sources missing)")
    if any(getattr(i, "semantic_json", None) is None for i in issues):
        pytest.skip("Issue.semantic_json is not populated by this build")
    results = verify(root, causal)
    assert any(results[d.finding_id].outcome == "verified" for d in causal)
