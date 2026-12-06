"""End to end: log-injection family verifier through ``VerificationEngine`` + ``LocalSandbox`` on Flask
fixture apps.  Vulnerable shapes forge a log record; sanitized/escaped variants and false-verification
negatives (print-only, response-only, JSON-encoded, secret-gated) never verify."""
from __future__ import annotations

import ast
import shutil
import sys
from pathlib import Path
from typing import List, Optional

import pytest

pytest.importorskip("flask")

from pyspector.findings.model import (  # noqa: E402
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo,
)
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"

LOG = dict(rule_id="LOG741", family="log-injection", sink_family="logging", verifier="log")


def make_descriptor(root: Path, marker: str, *, call: str, route: str, source_name: str, arg_index,
                    methods=("GET",), flow_shape="direct", encoding="query", fid: str = "1",
                    rel: str = "app.py") -> FindingDescriptor:
    src = (root / rel).read_text(encoding="utf-8")
    line = next(i for i, text in enumerate(src.split("\n"), 1) if marker in text)
    best = None
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno <= line <= node.end_lineno \
                and ast.unparse(node.func).replace(" ", "") == call.replace(" ", ""):
            if best is None or node.lineno >= best.lineno:
                best = node
    assert best is not None, "call %s not found at line %d" % (call, line)
    arg_node = best.args[arg_index] if arg_index is not None else best.func
    return FindingDescriptor(
        finding_id="pys1-" + fid.rjust(16, "0"), fingerprint="f" * 40, classification="causal",
        sink=SinkInfo(call=call, location=Location(file=rel, line=best.lineno, col=best.col_offset,
                                                   end_line=best.end_lineno, end_col=best.end_col_offset),
                      argument=ArgumentInfo(index=arg_index, expression=ast.get_source_segment(src, arg_node) or "")),
        file_path=rel, line_number=best.lineno, code=src.split("\n")[best.lineno - 1].strip(),
        flow_shape=flow_shape, request_encoding=encoding,
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind=("http-form" if encoding == "form"
                          else "http-query"), name=source_name),
        required_inputs=[InputSpec(name=source_name, location=encoding, role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=list(methods), handler="h")),
        **LOG)


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    work = tmp_path / "work"
    work.mkdir()

    class Space:
        def copy(self, name: str) -> Path:
            dest = tmp_path / ("app_" + name)
            shutil.copytree(FIXTURES / name, dest)
            return dest

        def verify(self, root: Path, descriptors: List[FindingDescriptor], attempts: int = 4):
            options = VerifyOptions(runtime="local", install_deps=False, python=sys.executable, oracle_wait_s=0.6,
                                    max_attempts=attempts, work_root=str(work),
                                    limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
            return VerificationEngine(root, options).verify(descriptors)

    return Space()


def assert_verified(result):
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.oracle.kind == "log-stream"
    assert result.sink_observation.matched_planned_sink and result.sink_observation.carries_canary
    assert any(c.kind == "negative" and c.passed and not c.effect_observed for c in result.controls)
    assert any(c.kind == "legitimate" and c.passed for c in result.controls)


def test_percent_arg_and_concat_are_verified(workspace):
    root = workspace.copy("log_forged_basic")
    d1 = make_descriptor(root, "SINK-PERCENT", call="logging.info", route="/login", source_name="user",
                         arg_index=1, methods=("POST",), encoding="form", fid="1")
    d2 = make_descriptor(root, "SINK-CONCAT", call="logging.warning", route="/search", source_name="q",
                         arg_index=0, flow_shape="concat", fid="2")
    results = workspace.verify(root, [d1, d2])
    assert_verified(results[d1.finding_id])
    assert_verified(results[d2.finding_id])


def test_fstring_into_log_file_is_verified(workspace):
    root = workspace.copy("log_forged_file")
    d = make_descriptor(root, "SINK-FSTRING-FILE", call="logging.error", route="/audit", source_name="actor",
                        arg_index=None, flow_shape="f-string", fid="3")
    r = workspace.verify(root, [d])[d.finding_id]
    assert_verified(r)
    assert r.plan.oracle.params["log_files"] == ["audit.log"]


def test_sanitized_crlf_is_not_verified(workspace):
    root = workspace.copy("log_safe_sanitized")
    d = make_descriptor(root, "SINK-SANITIZED", call="logging.info", route="/login", source_name="user",
                        arg_index=1, methods=("POST",), encoding="form", fid="4")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()


def test_repr_escaped_is_not_verified(workspace):
    root = workspace.copy("log_safe_escaped")
    d = make_descriptor(root, "SINK-REPR", call="logging.info", route="/login", source_name="user",
                        arg_index=1, methods=("POST",), encoding="form", fid="5")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()


@pytest.mark.parametrize("marker,route,fid", [
    ("SINK-PRINT", "/print", "6"),      # print() reaches stdout; the planned log call gets a constant
    ("SINK-REFLECT", "/reflect", "7"),  # only the HTTP response reflects the value
    ("SINK-JSON", "/json", "8"),        # JSON-encoded before logging
    ("SINK-SECRET", "/secret", "9"),    # only logged behind a secret admin token
])
def test_false_verification_negatives(workspace, marker, route, fid):
    root = workspace.copy("log_false_positives")
    d = make_descriptor(root, marker, call="logging.info", route=route, source_name="user", arg_index=1,
                        methods=("POST",), encoding="form", fid=fid)
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome != "verified" and not r.is_verified()
