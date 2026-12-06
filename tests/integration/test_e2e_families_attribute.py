"""End-to-end: dynamic-attribute verifier through ``VerificationEngine`` + the real Flask adapter + ``LocalSandbox``.

``setattr`` mass assignment (the new attribute is read back from persistent application state by separate GET
requests) and ``getattr`` over a request-seeded namespace (real scanner findings), plus ``hasattr`` (descriptor
built from the fixture's AST), are ``verified`` with passing controls and a sink observation bound to the planned
call.  An allowlisted ``setattr``, a handler that only ECHOES the chosen name as a JSON key from a throw-away
object, and a fixed mapping are not (an echo is never an effect).  Loopback only; ``PYSPECTOR_DISPOSABLE=1``.
"""
from __future__ import annotations

import ast
import json
import shutil
import warnings
from pathlib import Path
from typing import List

import pytest

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules
from pyspector.findings.enrich import descriptors_from_issues
from pyspector.findings.model import (
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


@pytest.fixture(autouse=True)
def disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def copy_fixture(tmp_path: Path, name: str, label: str = "") -> Path:
    dest = tmp_path / ("e2e_" + (label or name)) / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def scan(root: Path) -> List[FindingDescriptor]:
    """Real scan of ``root``; skips when the Rust core does not provide ``semantic_json`` (not driveable)."""
    files = []
    for path in sorted(root.rglob("*.py")):
        code = path.read_text(encoding="utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files.append({"file_path": path.relative_to(root).as_posix(), "content": code, "ast_json": ast_json})
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
    if not any(getattr(i, "semantic_json", None) for i in issues):
        pytest.skip("the Rust core does not populate Issue.semantic_json")
    return descriptors_from_issues(issues, str(root))


def make_engine(root: Path) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=2.0,
                            max_attempts=6, limits=ResourceLimits(build_timeout_s=30, start_timeout_s=30,
                                                                  request_timeout_s=10))
    return VerificationEngine(root, options)


def verify_one(root: Path):
    found = [d for d in scan(root) if d.verifier == "attribute"]
    assert found, "the scanner produced no dynamic-attribute finding"
    d = found[0]
    return d, make_engine(root).verify([d])[d.finding_id]


def manual_descriptor(root: Path, snippet: str, *, call: str, rule: str, sink_family: str, route: str,
                      source: str = "field") -> FindingDescriptor:
    """Descriptor of the ``call`` at the line containing ``snippet`` (attribute name = argument 1, query input)."""
    rel = "app.py"
    lines = (root / rel).read_text().splitlines()
    line = next(i for i, t in enumerate(lines, 1) if snippet in t)
    return FindingDescriptor(
        finding_id="pys1-" + "8" * 16, fingerprint="f" * 40, rule_id=rule, family="dynamic-attribute",
        sink_family=sink_family, classification="causal", verifier="attribute",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line, col=lines[line - 1].index(call)),
                      argument=ArgumentInfo(index=1, expression=source)),
        file_path=rel, line_number=line, code=lines[line - 1].strip(), request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s', 'title')" % source, kind="http-query", name=source),
        required_inputs=[InputSpec(name=source, location="query", role="tainted", required=False)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["GET"])))


def assert_causal_proof(result, kind: str, call: str) -> None:
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.oracle.kind == kind and result.oracle.observed
    so = result.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary and so.call == call
    kinds = {c.kind: c for c in result.controls}
    assert kinds["negative"].passed and not kinds["negative"].effect_observed
    assert kinds["legitimate"].passed
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan.verifier == "attribute"


# --------------------------------------------------------------------------------------------
# vulnerable shapes
# --------------------------------------------------------------------------------------------

def test_setattr_mass_assignment_is_verified_by_state_readback(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "attr_setattr_mass"))
    assert_causal_proof(r, "state-differential", "setattr")
    params = r.plan.oracle.params
    assert r.plan.request.form["field"] == [params["tokens"][0]]
    assert r.plan.request.form["value"] == [params["value_token"]]
    assert r.plan.sink.argument_index == 1
    assert "found as a key" in r.oracle.detail


def test_getattr_over_a_request_seeded_namespace_is_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "attr_getattr_ns"))
    assert_causal_proof(r, "attribute-probe", "getattr")
    seed = r.plan.oracle.params["tokens"][0]
    assert r.plan.request.query == {"field": ["pysattr"], "pysattr": [seed]}
    # the probe scope was widened to every argument (the token travels in the namespace, not in the name)
    assert r.plan.sink.argument_index is None


def test_hasattr_is_verified(tmp_path):
    root = copy_fixture(tmp_path, "attr_hasattr_ns")
    d = manual_descriptor(root, "hasattr(ns, field)", call="hasattr", rule="HASATTR837", sink_family="hasattr",
                          route="/has")
    r = make_engine(root).verify([d])[d.finding_id]
    assert_causal_proof(r, "attribute-probe", "hasattr")
    assert r.plan.oracle.params["call"] == "hasattr"


# --------------------------------------------------------------------------------------------
# safe variants and false-verification traps
# --------------------------------------------------------------------------------------------

def test_allowlisted_setattr_is_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "attr_safe_allowlist"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert r.attempts and all(a.status == 400 and not a.sink_observed for a in r.attempts)


def test_echoing_a_throwaway_object_is_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "attr_safe_ephemeral"))
    # the sink WAS reached with the canary and the response (200) echoes the name as a JSON key, but nothing
    # persists in application state: not an effect
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert r.attempts and all(a.status == 200 and a.sink_observed and not a.effect_observed for a in r.attempts)


def test_fixed_mapping_is_not_verified(tmp_path):
    root = copy_fixture(tmp_path, "attr_safe_mapped")
    d = manual_descriptor(root, "getattr(ns, field", call="getattr", rule="GETATTR828", sink_family="getattr",
                          route="/lookup")
    r = make_engine(root).verify([d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert r.attempts and all(not a.effect_observed for a in r.attempts)


@pytest.mark.parametrize("call,rule,expr", [("delattr", "DELATTR834", "delattr(ns, field)"),
                                            ("vars", "VARS840", "vars(ns)"), ("dir", "DIR849", "dir(ns)")])
def test_delattr_vars_dir_are_cleanly_refused(tmp_path, call, rule, expr):
    root = copy_fixture(tmp_path, "attr_getattr_ns", "refuse_" + call)
    app = root / "app.py"
    app.write_text(app.read_text().replace('getattr(ns, field, "n/a")', expr))
    d = manual_descriptor(root, expr, call=call, rule=rule, sink_family=call, route="/lookup")
    r = make_engine(root).verify([d])[d.finding_id]
    assert r.outcome == "skipped" and not r.is_verified()
    assert "no exploit plan could be built" in r.reason


# --------------------------------------------------------------------------------------------
# replay (fix proof support)
# --------------------------------------------------------------------------------------------

def test_replay_of_the_write_plan_reproduces_and_stops_after_an_allowlist(tmp_path):
    root = copy_fixture(tmp_path, "attr_setattr_mass", "orig")
    d, r = verify_one(root)
    assert_causal_proof(r, "state-differential", "setattr")
    eng = make_engine(root)
    same = eng.replay(copy_fixture(tmp_path, "attr_setattr_mass", "copy"), r.plan, d)
    assert same.outcome == "verified" and same.effect_observed
    assert set(r.plan.oracle.params["tokens"]).isdisjoint(same.result.plan.oracle.params["tokens"])
    fixed = copy_fixture(tmp_path, "attr_setattr_mass", "fixed")
    app = fixed / "app.py"
    text = app.read_text()
    app.write_text(text.replace("    setattr(profile, field, value)",
                                "    if field not in ('nickname', 'bio'):\n        return jsonify(error='no'), 400\n"
                                "    setattr(profile, field, value)"))
    after = eng.replay(fixed, r.plan, d)
    assert after.outcome == "not-reproduced" and not after.effect_observed


def test_replay_of_the_read_plan(tmp_path):
    root = copy_fixture(tmp_path, "attr_getattr_ns", "orig")
    d, r = verify_one(root)
    assert_causal_proof(r, "attribute-probe", "getattr")
    eng = make_engine(root)
    same = eng.replay(copy_fixture(tmp_path, "attr_getattr_ns", "copy"), r.plan, d)
    assert same.outcome == "verified" and same.effect_observed
    fixed = copy_fixture(tmp_path, "attr_getattr_ns", "fixed")
    app = fixed / "app.py"
    app.write_text(app.read_text().replace('field = request.args.get("field", "title")',
                                           'field = "title"'))
    after = eng.replay(fixed, r.plan, d)
    assert after.outcome == "not-reproduced" and not after.effect_observed
