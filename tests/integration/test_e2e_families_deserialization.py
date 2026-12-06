"""End-to-end: deserialization findings through ``VerificationEngine`` + the real Flask adapter + a
real ``LocalSandbox`` (instrumented app on loopback, per-run canary directory).

Vulnerable fixtures (``pickle.loads`` of a base64 form field, ``yaml.load`` with the unsafe loader of
the raw body) must be ``verified`` with the sink bound to the request and passing controls (the
gadget's one harmless action - writing this run's token to a marker file - actually ran); ``yaml.safe_load``
and an unreached sink must NOT be.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("flask")
pytest.importorskip("yaml")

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


def ast_descriptor(root: Path, marker: str, call: str, *, route: str, param: str, location: str,
                   sink_family: str, rule: str, encoding: str, rel: str = "app.py",
                   ident: str = "0") -> FindingDescriptor:
    """A descriptor built from the AST (no scanner): the call named ``call`` on the line containing
    ``marker``; the source is the single request input ``param`` carried via ``location``."""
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
    return FindingDescriptor(
        finding_id="pys1-%016x" % (abs(hash((rel, line, call, ident))) % (1 << 64)), fingerprint="f" * 40,
        rule_id=rule, family="deserialization", sink_family=sink_family, classification="causal",
        sink=SinkInfo(call=call, location=loc, argument=ArgumentInfo(index=0, expression=param)),
        verifier="deserialization", file_path=rel, line_number=line, code=text.split("\n")[line - 1].strip(),
        flow_shape="direct", request_encoding=encoding,
        source=SourceInfo(expression="request.%s" % ("form.get('%s')" % param if location == "form"
                                                      else "get_data(as_text=True)"),
                          kind=("http-form" if location == "form" else "http-body"), name=param),
        required_inputs=[InputSpec(name=param, location=location, role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["POST"])),
    )


def make_engine(root: Path, **kw: Any) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=1.0,
                            max_attempts=kw.pop("max_attempts", 6),
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10),
                            **kw)
    return VerificationEngine(root, options)


def verify(root: Path, descriptors: List[FindingDescriptor], **kw: Any) -> Dict[str, Any]:
    return make_engine(root, **kw).verify(descriptors)


def assert_verified(result, verifier: str = "deserialization") -> None:
    assert result.outcome == "verified", "%s: %s" % (result.outcome, result.reason)
    assert result.is_verified() and not result.proof_errors()
    so = result.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary
    assert any(c.kind == "negative" and c.passed and not c.effect_observed for c in result.controls)
    assert any(c.kind == "legitimate" and c.passed for c in result.controls)
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan is not None and result.plan.verifier == verifier
    assert result.oracle is not None and result.oracle.observed and result.oracle.kind == "canary-file"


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
def pickle_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "deser_pickle")
    d = ast_descriptor(root, "pickle.loads", "pickle.loads", route="/load", param="data", location="form",
                       sink_family="pickle-loads", rule="PY002", encoding="form")
    return root, d, verify(root, [d])


def test_pickle_gadget_is_verified(pickle_app):
    _root, d, results = pickle_app
    r = results[d.finding_id]
    assert_verified(r)
    assert r.plan.shape.get("sink_family") == "pickle-loads"


def test_pickle_wire_value_is_base64(pickle_app):
    import base64

    _root, d, results = pickle_app
    r = results[d.finding_id]
    value = r.plan.request.form["data"][0]
    base64.b64decode(value)  # does not raise: the wire value is valid base64


@pytest.fixture(scope="module")
def yaml_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "deser_yaml")
    d = ast_descriptor(root, "obj = yaml.load", "yaml.load", route="/config", param="body", location="body",
                       sink_family="yaml-load", rule="YAML001", encoding="body")
    return root, d, verify(root, [d])


def test_yaml_gadget_is_verified(yaml_app):
    _root, d, results = yaml_app
    r = results[d.finding_id]
    assert_verified(r)
    assert r.plan.shape.get("sink_family") == "yaml-load"


def test_yaml_wire_value_is_plain_text(yaml_app):
    _root, d, results = yaml_app
    r = results[d.finding_id]
    assert r.plan.request.body is not None
    assert r.plan.request.body.startswith("!!python/object/apply:os.system")


# --------------------------------------------------------------------------------------------
# safe variants and traps
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def safe_yaml_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "deser_safe_yaml")
    d = ast_descriptor(root, "obj = yaml.safe_load", "yaml.safe_load", route="/config", param="body", location="body",
                       sink_family="yaml-load", rule="YAML001", encoding="body")
    return root, d, verify(root, [d])


def test_safe_load_is_not_verified(safe_yaml_app):
    """``yaml.safe_load`` rejects the gadget tag outright (``ConstructorError`` -> 400): the marker is
    never written, so the oracle never observes the effect."""
    _root, d, results = safe_yaml_app
    r = results[d.finding_id]
    assert_not_verified(r)
    assert r.attempts and not any(a.effect_observed for a in r.attempts)
    assert any(a.status == 400 for a in r.attempts)


@pytest.fixture(scope="module")
def unreached_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "deser_unreached")
    d = ast_descriptor(root, "obj = pickle.loads", "pickle.loads", route="/load", param="data", location="form",
                       sink_family="pickle-loads", rule="PY002", encoding="form")
    return root, d, verify(root, [d])


def test_unreached_sink_is_not_verified(unreached_app):
    _root, d, results = unreached_app
    r = results[d.finding_id]
    assert_not_verified(r)
    assert any(a.status == 500 for a in r.attempts)
    assert not any(a.sink_observed for a in r.attempts)
