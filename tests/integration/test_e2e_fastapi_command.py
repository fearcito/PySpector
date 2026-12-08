"""End-to-end: FastAPI/Starlette adapter -> VerificationEngine -> LocalSandbox -> command-injection verifier.

Descriptors come from the REAL scanner (``run_scan`` + ``descriptors_from_issues``) wherever the Rust core
understands the framework, and from a small AST-based helper for Starlette ``Request`` handlers.  Every
app is started for real (uvicorn on an ephemeral loopback port, instrumented copy of the project); the
exploit is a harmless marker file in the per-run canary directory.

Positive fixtures must end ``verified`` with a matched, canary-carrying sink and passing negative and
legitimate controls.  Negative fixtures (sanitised, typed/enum-rejected, never reaching the sink, error
pages echoing the payload, auth-protected) must NOT verify.

The local sandbox needs a disposable environment: each test sets ``PYSPECTOR_DISPOSABLE=1`` with
``monkeypatch``.
"""
from __future__ import annotations

import ast
import json
import shutil
import tempfile
import textwrap
import warnings
from pathlib import Path
from typing import Dict, List, Optional

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("uvicorn")
pytest.importorskip("starlette")

from pyspector.findings.model import (  # noqa: E402
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, SinkInfo, SourceInfo)
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "fastapi"


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def copy_fixture(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / "apps" / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def write_project(tmp_path: Path, name: str, files: Dict[str, str]) -> Path:
    root = tmp_path / "apps" / name
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return root


def scan_descriptors(source: Path) -> List[FindingDescriptor]:
    """Real scanner over a copy of ``source`` in a neutral directory (the scanner's pattern rules skip
    paths with a ``test_*`` component, which pytest's ``tmp_path`` has)."""
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules
    from pyspector.findings import enrich

    scratch = Path(tempfile.mkdtemp(prefix="pys-scan-"))
    try:
        root = scratch / "proj"
        shutil.copytree(source, root, ignore=shutil.ignore_patterns("__pycache__"))
        files = []
        for path in sorted(root.rglob("*.py")):
            code = path.read_text()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
            files.append({"file_path": path.relative_to(root).as_posix(), "content": code, "ast_json": ast_json})
        issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
        if issues and getattr(issues[0], "semantic_json", None) is None:
            pytest.skip("Issue.semantic_json is not populated by this build")
        return [d for d in enrich.descriptors_from_issues(issues, str(root)) if d.family == "command-injection"]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def ast_descriptor(root: Path, rel: str, function: str, kind: str, name: str, expression: str,
                   finding_id: str, call_name: str = "os.system") -> FindingDescriptor:
    """A command-injection descriptor for the ``call_name(...)`` call inside ``function`` (qualname),
    located with :mod:`ast` (exact spans), for handlers the Rust core does not model."""
    tree = ast.parse((root / rel).read_text())
    source = (root / rel).read_text()
    lines = source.splitlines()
    found = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and ast.unparse(sub.func) == call_name and _qualifies(tree, node, function):
                    found = (node, sub)
    assert found is not None, function
    func, call = found
    arg = call.args[0]
    return FindingDescriptor(
        finding_id=finding_id, fingerprint="f" * 40, rule_id="PY103", family="command-injection",
        sink_family="os-system" if call_name == "os.system" else "subprocess", classification="causal",
        verifier="command", sink=SinkInfo(call=call_name,
                      location=Location(file=rel, line=call.lineno, col=call.col_offset, end_line=call.end_lineno,
                                        end_col=call.end_col_offset),
                      argument=ArgumentInfo(index=0, expression=ast.unparse(arg),
                                            location=Location(file=rel, line=arg.lineno, col=arg.col_offset,
                                                              end_line=arg.end_lineno, end_col=arg.end_col_offset)),
                      function=function),
        file_path=rel, line_number=call.lineno, code=lines[call.lineno - 1].strip(), flow_shape="concat",
        request_encoding={"http-query": "query", "http-json": "json", "http-path": "path"}.get(kind, "unknown"),
        source=SourceInfo(expression=expression, kind=kind, name=name),
        required_inputs=[InputSpec(name=name, location={"http-query": "query", "http-json": "json",
                                                        "http-path": "path"}[kind], role="tainted", required=True)],
        entry=EntryContext(framework="starlette"))


def _qualifies(tree: ast.Module, func: ast.AST, qualname: str) -> bool:
    parts = qualname.split(".")
    if len(parts) == 1:
        return getattr(func, "name", None) == parts[0]
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == parts[0] and func in node.body:
            return getattr(func, "name", None) == parts[1]
    return False


def make_engine(root: Path, tmp_path: Path, monkeypatch, **opt) -> VerificationEngine:
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    options = VerifyOptions(runtime="local", install_deps=False, oracle_wait_s=2.0, max_attempts=6,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=40, request_timeout_s=10),
                            work_root=str(work), **opt)
    return VerificationEngine(root, options)


def assert_verified(result, *, route_hint: str = "") -> None:
    assert result.outcome == "verified", "%s: %s %s" % (route_hint, result.outcome, result.reason)
    assert result.is_verified() and not result.proof_errors()
    assert result.framework == "fastapi"
    assert result.sink_observation is not None
    assert result.sink_observation.matched_planned_sink and result.sink_observation.carries_canary
    kinds = {(c.kind, c.passed) for c in result.controls}
    assert ("negative", True) in kinds and ("legitimate", True) in kinds
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan is not None and result.plan.verifier == "command"


def by_function(descriptors: List[FindingDescriptor]) -> Dict[str, FindingDescriptor]:
    return {d.sink.function or "": d for d in descriptors}


# --------------------------------------------------------------------------------------------
# positive: single file, every input location
# --------------------------------------------------------------------------------------------

def test_single_file_app_every_input_kind_is_verified(tmp_path: Path, monkeypatch):
    root = copy_fixture(tmp_path, "cmd_single")
    descriptors = scan_descriptors(root)
    assert {d.sink.function for d in descriptors} == {"ping", "lookup", "create_job", "tool", "raw"}
    results = make_engine(root, tmp_path, monkeypatch).verify(descriptors)
    by_fn = by_function(descriptors)
    for fn in ("ping", "lookup", "create_job", "tool", "raw"):
        assert_verified(results[by_fn[fn].finding_id], route_hint=fn)
    # the reproduction request really carried the payload where the route reads it
    reqs = {fn: results[by_fn[fn].finding_id].reproduction.requests[0] for fn in by_fn}
    assert reqs["ping"].query.get("host") and reqs["ping"].path == "/ping"
    assert reqs["lookup"].path.startswith("/lookup/") and reqs["lookup"].path != "/lookup/{name}"
    assert reqs["tool"].headers.get("x-tool")
    assert reqs["raw"].json["cmd"] and reqs["raw"].method == "POST"
    # the JSON body route is reached through its required sibling: the handler 400s unless job_type == "scan"
    jobs = reqs["create_job"]
    assert jobs.json["job_type"] == "scan" and jobs.json["target"] and jobs.method == "POST"


# --------------------------------------------------------------------------------------------
# positive: package with sub-routers, prefixes from settings, typed siblings, native launch
# --------------------------------------------------------------------------------------------

def test_package_layout_with_nested_routers_is_verified_and_auth_route_is_not(tmp_path: Path, monkeypatch):
    root = copy_fixture(tmp_path, "cmd_package")
    descriptors = scan_descriptors(root)
    by_fn = {(d.file_path, d.sink.function): d for d in descriptors}
    ping = by_fn[("app/routers/tools.py", "ping")]
    convert = by_fn[("app/routers/items.py", "convert")]
    # the scanner reports the ``shell=True`` pattern without a source (static-only); name the source by hand
    files = ast_descriptor(root, "app/routers/tools.py", "files", "http-path", "file_path", "file_path",
                           "pys1-" + "e" * 16, call_name="subprocess.call")
    admin = by_fn[("app/routers/admin.py", "run")]
    results = make_engine(root, tmp_path, monkeypatch).verify([ping, convert, files, admin])
    assert_verified(results[ping.finding_id], route_hint="ping")
    assert_verified(results[convert.finding_id], route_hint="convert")
    assert_verified(results[files.finding_id], route_hint="files")
    # request construction: nested prefix, typed int sibling in the path, model body with the payload
    conv_req = results[convert.finding_id].reproduction.requests[0]
    assert conv_req.path == "/api/v1/catalog/items/1/convert" and conv_req.method == "POST"
    assert conv_req.json["source"] and conv_req.encoding == "json"
    ping_req = results[ping.finding_id].reproduction.requests[0]
    assert ping_req.path in ("/tools/ping", "/api/v1/tools/ping")
    # the admin route sits behind OAuth2PasswordBearer: every attempt gets 401, nothing runs
    adm = results[admin.finding_id]
    assert adm.outcome != "verified" and not adm.is_verified()
    assert adm.attempts and all(a.status == 401 for a in adm.attempts if a.status)


# --------------------------------------------------------------------------------------------
# positive: factory + lifespan + routes registered by a function that receives the app
# --------------------------------------------------------------------------------------------

def test_factory_app_with_lifespan_and_register_function_is_verified(tmp_path: Path, monkeypatch):
    root = copy_fixture(tmp_path, "cmd_factory")
    descriptors = scan_descriptors(root)
    assert len(descriptors) == 2
    results = make_engine(root, tmp_path, monkeypatch).verify(descriptors)
    for d in descriptors:
        assert_verified(results[d.finding_id], route_hint=d.sink.function or "")
    reqs = {d.sink.function: results[d.finding_id].reproduction.requests[0] for d in descriptors}
    assert reqs["register_routes.<locals>.ping"].path == "/v2/svc/ping"
    jobs = reqs["register_routes.<locals>.jobs"]
    assert jobs.method == "POST" and jobs.path == "/v2/svc/jobs" and jobs.query.get("target")


# --------------------------------------------------------------------------------------------
# positive: Starlette route tables, Mount, HTTPEndpoint, Request-object reads
# --------------------------------------------------------------------------------------------

def test_starlette_tables_are_verified(tmp_path: Path, monkeypatch):
    root = copy_fixture(tmp_path, "cmd_starlette")
    descriptors = [
        ast_descriptor(root, "app.py", "ping", "http-query", "host", 'request.query_params.get("host")', "pys1-" + "a" * 16),
        ast_descriptor(root, "app.py", "lookup", "http-path", "name", 'request.path_params["name"]', "pys1-" + "b" * 16),
        ast_descriptor(root, "app.py", "Tools.post", "http-json", "cmd", 'data["cmd"]', "pys1-" + "c" * 16),
    ]
    results = make_engine(root, tmp_path, monkeypatch).verify(descriptors)
    for d in descriptors:
        r = results[d.finding_id]
        assert_verified(r, route_hint=d.sink.function or "")
    reqs = {d.sink.function: results[d.finding_id].reproduction.requests[0] for d in descriptors}
    assert reqs["ping"].path == "/api/ping" and reqs["ping"].query.get("host")
    assert reqs["lookup"].path.startswith("/api/lookup/")
    assert reqs["Tools.post"].path == "/api/tools" and reqs["Tools.post"].method == "POST"
    assert reqs["Tools.post"].json["cmd"]


# --------------------------------------------------------------------------------------------
# a route that needs sibling inputs of several kinds is still reached
# --------------------------------------------------------------------------------------------

def test_required_query_header_and_literal_siblings_are_supplied(tmp_path: Path, monkeypatch):
    root = write_project(tmp_path, "needs_siblings", {
        "requirements.txt": "fastapi\nuvicorn\n",
        "main.py": '''
            import os
            from typing import Literal

            from fastapi import FastAPI, Header, HTTPException, Query

            app = FastAPI()


            @app.get("/run")
            def run(cmd: str, mode: str, x_api: str = Header(...), limit: int = Query(..., ge=5),
                    kind: Literal["fast", "slow"] = "fast"):
                if mode != "fast":
                    raise HTTPException(status_code=400, detail="bad mode")
                os.system("echo run " + cmd)
                return {"ok": True}
        ''',
    })
    descriptors = scan_descriptors(root)
    assert len(descriptors) == 1
    result = make_engine(root, tmp_path, monkeypatch).verify(descriptors)[descriptors[0].finding_id]
    assert_verified(result, route_hint="run")
    request = result.reproduction.requests[0]
    assert request.query["mode"] == ["fast"] and request.query["limit"] == ["5"] and request.query["cmd"]
    assert request.headers["x-api"] == "sample"


# --------------------------------------------------------------------------------------------
# negatives: false-verification traps
# --------------------------------------------------------------------------------------------

def test_safe_variants_are_not_verified(tmp_path: Path, monkeypatch):
    root = copy_fixture(tmp_path, "safe_variants")
    descriptors = scan_descriptors(root)
    by_fn = by_function(descriptors)
    assert set(by_fn) == {"quoted", "argv", "choice", "number", "jobs", "debug"}
    results = make_engine(root, tmp_path, monkeypatch).verify(descriptors)
    for fn, d in by_fn.items():
        r = results[d.finding_id]
        assert r.outcome != "verified" and not r.is_verified(), "%s must not verify (%s)" % (fn, r.reason)
        assert r.sink_observation is None or not (r.sink_observation.matched_planned_sink and r.sink_observation.carries_canary
                                                  and r.outcome == "verified")
    # the app answered: attempts were really made (infrastructure was fine)
    assert results[by_fn["quoted"].finding_id].outcome == "not-reproduced"
    assert results[by_fn["jobs"].finding_id].outcome == "not-reproduced"
    assert results[by_fn["argv"].finding_id].outcome in ("not-reproduced", "skipped")   # argv sinks are never exploited
    # typed / enum parameters reject the payload before the handler runs (skipped: they cannot carry one)
    for fn in ("choice", "number"):
        assert results[by_fn[fn].finding_id].outcome in ("not-reproduced", "inconclusive", "skipped")


def test_error_page_that_echoes_the_payload_and_unreached_sink_are_not_verified(tmp_path: Path, monkeypatch):
    root = copy_fixture(tmp_path, "safe_variants")
    # the scanner does not flag the hard-coded ``os.system("true")``; build the finding by hand from the AST
    broken = ast_descriptor(root, "main.py", "broken", "http-query", "host", "host", "pys1-" + "d" * 16)
    descriptors = scan_descriptors(root)
    debug = by_function(descriptors)["debug"]
    results = make_engine(root, tmp_path, monkeypatch).verify([broken, debug])
    r_broken, r_debug = results[broken.finding_id], results[debug.finding_id]
    assert r_broken.outcome != "verified" and not r_broken.is_verified()
    assert any(a.status == 500 for a in r_broken.attempts)         # the payload came back in a 500: not proof
    assert r_debug.outcome == "not-reproduced" and not r_debug.is_verified()   # the sink needs a header nobody sends


def test_verified_and_safe_findings_share_one_app_run(tmp_path: Path, monkeypatch):
    """One application start serves the vulnerable and the sanitised route: verdicts are independent."""
    root = write_project(tmp_path, "mixed", {
        "requirements.txt": "fastapi\nuvicorn\n",
        "main.py": '''
            import os
            import shlex

            from fastapi import FastAPI

            app = FastAPI()


            @app.get("/vulnerable")
            def vulnerable(host: str):
                os.system("echo ping " + host)
                return {"ok": True}


            @app.get("/sanitized")
            def sanitized(host: str):
                os.system("echo ping " + shlex.quote(host))
                return {"ok": True}
        ''',
    })
    descriptors = scan_descriptors(root)
    by_fn = by_function(descriptors)
    results = make_engine(root, tmp_path, monkeypatch).verify(descriptors)
    assert_verified(results[by_fn["vulnerable"].finding_id], route_hint="vulnerable")
    assert results[by_fn["sanitized"].finding_id].outcome == "not-reproduced"


def test_import_failure_of_the_app_is_inconclusive_not_a_security_result(tmp_path: Path, monkeypatch):
    root = write_project(tmp_path, "broken_import", {
        "requirements.txt": "fastapi\nuvicorn\n",
        "main.py": '''
            import os

            import pyspector_no_such_module_xyz
            from fastapi import FastAPI

            app = FastAPI()


            @app.get("/run")
            def run(host: str):
                os.system("echo " + host)
        ''',
    })
    descriptors = scan_descriptors(root)
    assert descriptors
    result = make_engine(root, tmp_path, monkeypatch).verify(descriptors)[descriptors[0].finding_id]
    assert result.outcome == "inconclusive" and not result.is_verified()
