"""End-to-end: open-redirect findings through ``VerificationEngine`` + the real Flask adapter + a real
``LocalSandbox`` (instrumented app on loopback).

Vulnerable fixtures must be ``verified`` with the sink bound to the request and passing controls (a 3xx
``Location`` header pointing at the oracle host, NEVER followed/fetched by us); the negative control
(a relative/allowed path) must stay on-site and must NOT be flagged; safe variants (allowlisted
destinations) and a false-verification trap (unreached sink echoing the payload in an error page) must
NOT be verified.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("flask")

import shutil

from pyspector.findings.model import (
    ArgumentInfo,
    EntryContext,
    FindingDescriptor,
    InputSpec,
    Location,
    RouteContext,
    SinkInfo,
    SourceInfo,
)
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


# --------------------------------------------------------------------------------------------
# harness (self-contained: see test_e2e_families_path.py for the shared convention)
# --------------------------------------------------------------------------------------------

def copy_fixture(tmp_path_factory, name: str) -> Path:
    root = tmp_path_factory.mktemp("e2e_" + name) / "proj"
    shutil.copytree(FIXTURES / name, root)
    return root


def line_of(root: Path, rel: str, marker: str) -> int:
    for i, text in enumerate((root / rel).read_text(encoding="utf-8").split("\n"), 1):
        if marker in text:
            return i
    raise AssertionError("marker %r not found in %s" % (marker, rel))


def ast_descriptor(root: Path, marker: str, call: str, *, route: str, param: str, flow: str,
                   expression: Optional[str] = None, rel: str = "app.py",
                   ident: str = "0") -> FindingDescriptor:
    """A descriptor built from the AST (no scanner): the call named ``call`` on the line containing
    ``marker``; the source is the query parameter ``param``."""
    text = (root / rel).read_text(encoding="utf-8")
    line = line_of(root, rel, marker)
    last = call.rsplit(".", 1)[-1]
    node = None
    for n in ast.walk(ast.parse(text)):
        if isinstance(n, ast.Call) and n.lineno == line:
            f = n.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
            if name == last and (node is None or n.col_offset < node.col_offset):
                node = n
    assert node is not None, "call %r not found on line %d" % (call, line)
    loc = Location(file=rel, line=line, col=node.col_offset, end_line=node.end_lineno, end_col=node.end_col_offset)
    arg_expr = expression if expression is not None else param
    return FindingDescriptor(
        finding_id="pys1-%016x" % (abs(hash((rel, line, call, ident))) % (1 << 64)), fingerprint="f" * 40,
        rule_id="OPEN_REDIRECT001", family="open-redirect", sink_family="redirect", classification="causal",
        sink=SinkInfo(call=call, location=loc, argument=ArgumentInfo(index=0, expression=arg_expr)),
        verifier="redirect", file_path=rel, line_number=line, code=text.split("\n")[line - 1].strip(),
        flow_shape=flow, request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s')" % param, kind="http-query", name=param),
        required_inputs=[InputSpec(name=param, location="query", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["GET"])),
    )


def make_engine(root: Path, **kw: Any) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=1.0,
                            max_attempts=kw.pop("max_attempts", 8),
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10),
                            **kw)
    return VerificationEngine(root, options)


def verify(root: Path, descriptors: List[FindingDescriptor], **kw: Any) -> Dict[str, Any]:
    return make_engine(root, **kw).verify(descriptors)


def assert_verified(result, verifier: str = "redirect") -> None:
    assert result.outcome == "verified", "%s: %s" % (result.outcome, result.reason)
    assert result.is_verified() and not result.proof_errors()
    so = result.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary
    assert any(c.kind == "negative" and c.passed and not c.effect_observed for c in result.controls)
    assert any(c.kind == "legitimate" and c.passed for c in result.controls)
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan is not None and result.plan.verifier == verifier
    assert result.oracle is not None and result.oracle.observed and result.oracle.kind == "redirect-location"


def assert_not_verified(result) -> None:
    assert result.outcome != "verified", "false verification: %s" % (result.oracle and result.oracle.detail)
    assert not result.is_verified()


@pytest.fixture(autouse=True)
def _disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


# --------------------------------------------------------------------------------------------
# vulnerable fixtures
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def basic_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "redirect_basic")
    d = ast_descriptor(root, "redirect(target)", "redirect", route="/go", param="next", flow="direct")
    return root, d, verify(root, [d])


def test_whole_target_control_is_verified(basic_app):
    _root, d, results = basic_app
    r = results[d.finding_id]
    assert_verified(r)
    assert r.plan.shape.get("position") == "whole"


def test_request_never_follows_the_redirect(basic_app):
    _root, d, results = basic_app
    r = results[d.finding_id]
    assert r.plan.request.follow_redirects is False
    assert all(not c.request.follow_redirects for c in r.plan.controls)


@pytest.fixture(scope="module")
def authority_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "redirect_host_concat")
    d = ast_descriptor(root, "redirect(target)", "redirect", route="/go", param="host", flow="concat",
                       expression="'https://' + host")
    return root, d, verify(root, [d])


def test_authority_only_control_is_verified(authority_app):
    _root, d, results = authority_app
    r = results[d.finding_id]
    assert_verified(r)
    assert r.plan.shape.get("position") == "authority"


# --------------------------------------------------------------------------------------------
# safe variants and traps
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def allowlist_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "redirect_safe_allowlist")
    d = ast_descriptor(root, "redirect(target)", "redirect", route="/go", param="next", flow="direct")
    return root, d, verify(root, [d])


def test_relative_path_enforcement_is_not_verified(allowlist_app):
    """The negative control (a relative, on-site path) is exactly what this route allows, so it stays
    on-site - the same shape is all the allowlist lets through, so the effect is never observed."""
    _root, d, results = allowlist_app
    r = results[d.finding_id]
    assert_not_verified(r)
    assert r.attempts and not any(a.effect_observed for a in r.attempts)


@pytest.fixture(scope="module")
def unreached_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "redirect_unreached")
    d = ast_descriptor(root, "redirect(target)", "redirect", route="/go", param="next", flow="direct")
    return root, d, verify(root, [d])


def test_unreached_sink_echoing_the_payload_is_not_verified(unreached_app):
    _root, d, results = unreached_app
    r = results[d.finding_id]
    assert_not_verified(r)
    assert any(a.status == 500 for a in r.attempts)
    assert not any(a.sink_observed for a in r.attempts)
