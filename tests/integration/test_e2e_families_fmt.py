"""End-to-end: unsafe-format verifier through ``VerificationEngine`` + the real Flask adapter + ``LocalSandbox``.

``str.format`` with a request-controlled format string (real scanner finding) and the second-order shape
``str.replace`` -> ``str.format`` (descriptor built from the fixture's AST: the scanner does not report that
``replace``) are ``verified`` through the padded-attribute oracle with passing controls and a sink observation
bound to the planned call.  Escaped braces, a strict allowlist, a flag-off handler echoing the payload and a fixed
tree are not.  Loopback only; ``PYSPECTOR_DISPOSABLE=1``.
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
    found = [d for d in scan(root) if d.verifier == "fmt"]
    assert found, "the scanner produced no unsafe-format finding"
    d = found[0]
    return d, make_engine(root).verify([d])[d.finding_id]


def replace_descriptor(root: Path) -> FindingDescriptor:
    """Descriptor of ``PAGE.replace("@@BODY@@", body)`` (REPLACE879, replacement argument tainted)."""
    rel = "app.py"
    lines = (root / rel).read_text().splitlines()
    line = next(i for i, t in enumerate(lines, 1) if 'PAGE.replace("@@BODY@@", body)' in t)
    return FindingDescriptor(
        finding_id="pys1-" + "9" * 16, fingerprint="f" * 40, rule_id="REPLACE879", family="unsafe-format",
        sink_family="str-replace", classification="causal", verifier="fmt",
        sink=SinkInfo(call="PAGE.replace", location=Location(file=rel, line=line, col=lines[line - 1].index("PAGE")),
                      argument=ArgumentInfo(index=1, expression="body"), function="page"),
        file_path=rel, line_number=line, code=lines[line - 1].strip(), request_encoding="form",
        source=SourceInfo(expression="request.form.get('body', 'nothing here')", kind="http-form", name="body"),
        required_inputs=[InputSpec(name="body", location="form", role="tainted", required=False)],
        entry=EntryContext(framework="flask", route=RouteContext(path="/page", methods=["POST"], handler="page")))


def assert_causal_proof(result, call: str) -> None:
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.oracle.kind == "response-contains" and result.oracle.observed
    so = result.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary and so.call.endswith(call)
    kinds = {c.kind: c for c in result.controls}
    assert kinds["negative"].passed and not kinds["negative"].effect_observed
    assert kinds["legitimate"].passed
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan.verifier == "fmt"


def test_format_string_from_the_request_is_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "fmt_format_direct"))
    assert_causal_proof(r, "format")
    token = r.plan.oracle.params["tokens"][0]
    width = r.plan.oracle.params["width"]
    assert r.plan.request.query["template"] == ["%s{user.__class__.__name__:*^%d}" % (token, width)]
    assert r.oracle.data["attribute"] == "User"
    assert r.plan.shape["payload"] == "field-user"


def test_replace_then_format_second_order_is_verified(tmp_path):
    root = copy_fixture(tmp_path, "fmt_replace_format")
    d = replace_descriptor(root)
    r = make_engine(root).verify([d])[d.finding_id]
    assert_causal_proof(r, "replace")
    assert r.plan.request.encoding == "form" and r.plan.request.method == "POST"
    assert r.plan.sink.argument_index == 1
    assert r.oracle.data["attribute"] in ("str", "Site")
    assert r.to_report_fields()["exploitation"]["outcome"] == "verified"


def test_escaped_braces_are_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "fmt_safe_escaped"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    # the format call WAS reached with the canary (200) but the field was never evaluated
    assert r.attempts and all(a.status == 200 and a.sink_observed and not a.effect_observed for a in r.attempts)


def test_strict_allowlist_is_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "fmt_safe_regex"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert r.attempts and all(a.status == 400 for a in r.attempts)


def test_flag_off_handler_echoing_the_payload_is_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "fmt_unreached"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert r.attempts and all(a.status == 500 and not a.sink_observed for a in r.attempts)


def test_replace_search_string_is_cleanly_refused(tmp_path):
    root = copy_fixture(tmp_path, "fmt_replace_format")
    d = replace_descriptor(root)
    d.sink.argument.index = 0                  # search string: no binding oracle exists
    r = make_engine(root).verify([d])[d.finding_id]
    assert r.outcome == "skipped" and not r.is_verified()
    assert "search string" in r.reason


def test_replay_reproduces_on_a_copy_and_not_after_the_fix(tmp_path):
    root = copy_fixture(tmp_path, "fmt_format_direct", "orig")
    d, r = verify_one(root)
    assert_causal_proof(r, "format")
    eng = make_engine(root)
    same = eng.replay(copy_fixture(tmp_path, "fmt_format_direct", "copy"), r.plan, d)
    assert same.outcome == "verified" and same.effect_observed
    assert set(r.plan.oracle.params["tokens"]).isdisjoint(same.result.plan.oracle.params["tokens"])
    fixed = copy_fixture(tmp_path, "fmt_format_direct", "fixed")
    app = fixed / "app.py"
    app.write_text(app.read_text().replace("return template.format(user=user)",
                                           'return template.replace("{", "{{").replace("}", "}}").format(user=user)'))
    after = eng.replay(fixed, r.plan, d)
    assert after.outcome == "not-reproduced" and not after.effect_observed
