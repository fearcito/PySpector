"""End-to-end: SSTI verifier through ``VerificationEngine`` + the real Flask adapter + ``LocalSandbox``.

Real scanner findings on copies of the Flask fixtures (outside ``tests/fixtures``): a template string taken whole
from the request and a request value concatenated into a template source (POST form) are ``verified`` with the
arithmetic oracle, passing controls and a sink observation bound to ``render_template_string``; a handler that
strips the template delimiters, a handler that never renders (flag off, error page echoing the payload) and a
fixed tree are not.  Loopback only; ``PYSPECTOR_DISPOSABLE=1``.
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
from pyspector.findings.model import FindingDescriptor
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
    found = [d for d in scan(root) if d.verifier == "ssti"]
    assert found, "the scanner produced no SSTI finding"
    d = found[0]
    return d, make_engine(root).verify([d])[d.finding_id]


def assert_causal_proof(result) -> None:
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.oracle.kind == "response-contains" and result.oracle.observed
    so = result.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary
    assert so.call == "render_template_string"
    kinds = {c.kind: c for c in result.controls}
    assert kinds["negative"].passed and not kinds["negative"].effect_observed
    assert kinds["legitimate"].passed
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan.verifier == "ssti" and result.plan.shape["engine"] == "jinja2"


def test_template_string_from_the_request_is_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "ssti_direct"))
    assert_causal_proof(r)
    assert r.plan.request.encoding == "query"
    token = r.plan.oracle.params["tokens"][0]
    a, b = r.plan.oracle.params["operands"]
    assert r.plan.request.query["tpl"] == ["%s{{%d*%d}}" % (token, a, b)]
    assert r.oracle.data["product"] == a * b


def test_concatenated_template_source_via_post_form_is_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "ssti_concat"))
    assert_causal_proof(r)
    assert r.plan.request.encoding == "form" and r.plan.request.method == "POST"
    fields = r.to_report_fields()
    assert fields["exploitation"]["outcome"] == "verified" and fields["poc"]["commands"]


def test_stripped_delimiters_are_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "ssti_safe_stripped"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    # the sink WAS reached with the canary (status 200) but nothing was evaluated
    assert r.attempts and all(a.status == 200 and a.sink_observed and not a.effect_observed for a in r.attempts)


def test_handler_that_never_renders_and_echoes_the_payload_is_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "ssti_unreached"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert r.attempts and all(a.status == 500 and not a.sink_observed for a in r.attempts)


def test_replay_reproduces_on_a_copy_and_not_after_the_fix(tmp_path):
    root = copy_fixture(tmp_path, "ssti_direct", "orig")
    d, r = verify_one(root)
    assert_causal_proof(r)
    eng = make_engine(root)
    same = eng.replay(copy_fixture(tmp_path, "ssti_direct", "copy"), r.plan, d)
    assert same.outcome == "verified" and same.effect_observed
    assert set(r.plan.oracle.params["tokens"]).isdisjoint(same.result.plan.oracle.params["tokens"])
    fixed = copy_fixture(tmp_path, "ssti_direct", "fixed")
    app = fixed / "app.py"
    app.write_text(app.read_text().replace("render_template_string(tpl)",
                                           'render_template_string("{{ tpl }}", tpl=tpl)'))
    after = eng.replay(fixed, r.plan, d)
    assert after.outcome == "not-reproduced" and not after.effect_observed
