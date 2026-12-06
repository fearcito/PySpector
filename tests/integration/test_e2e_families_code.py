"""End-to-end: code-injection verifier through ``VerificationEngine`` + the real Flask adapter + ``LocalSandbox``.

Fixtures are copied OUTSIDE ``tests/fixtures`` (the scanner's default exclusions skip fixtures), scanned with the
REAL scanner (``run_scan`` + ``descriptors_from_issues``) and driven through the instrumented app: vulnerable apps
are ``verified`` with passing negative/legitimate controls and a sink observation bound to the planned call;
safe variants and false-verification traps (error page echoing the payload, flag-off handler, a calculator page
that multiplies the inert control too, a stale marker) are not.  Loopback only; ``PYSPECTOR_DISPOSABLE=1``.
"""
from __future__ import annotations

import ast
import json
import shutil
import warnings
from pathlib import Path
from typing import Dict, List

import pytest

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules
from pyspector.findings.enrich import descriptors_from_issues
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.families import code as code_module
from pyspector.verify.families.code import CodeVerifier
from pyspector.verify.models import ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.base import HttpResult, RunningApp
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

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


def code_findings(root: Path) -> List[FindingDescriptor]:
    found = [d for d in scan(root) if d.verifier == "code"]
    assert found, "the scanner produced no code-injection finding for %s" % root
    return found


def make_engine(root: Path, **kwargs) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=2.0,
                            max_attempts=6, limits=ResourceLimits(build_timeout_s=30, start_timeout_s=30,
                                                                  request_timeout_s=10), **kwargs)
    return VerificationEngine(root, options)


def verify_one(root: Path, **kwargs):
    d = code_findings(root)[0]
    return d, make_engine(root, **kwargs).verify([d])[d.finding_id]


def assert_causal_proof(result, kind: str) -> None:
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.oracle is not None and result.oracle.kind == kind and result.oracle.observed
    so = result.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary
    kinds = {c.kind: c for c in result.controls}
    assert kinds["negative"].passed and not kinds["negative"].effect_observed
    assert kinds["legitimate"].passed
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan is not None and result.plan.verifier == "code"


# --------------------------------------------------------------------------------------------
# vulnerable shapes
# --------------------------------------------------------------------------------------------

def test_eval_calculator_is_verified_with_arithmetic_oracle(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "code_eval_calc"))
    assert_causal_proof(r, "response-contains")
    assert r.plan.shape["family"] == "arithmetic"
    # the proof carries the fresh operands; the product is in the response of THIS request only
    params = r.plan.oracle.params
    assert params["tokens"][0] in str(r.plan.request.query)
    assert r.reproduction.curl and "expr=" in r.reproduction.curl[0]


def test_exec_with_json_body_is_verified_with_canary_file(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "code_exec_json"))
    assert_causal_proof(r, "canary-file")
    assert r.plan.request.encoding == "json" and r.plan.request.method == "POST"
    assert r.plan.shape["family"] == "marker"


def test_report_fields_of_a_verified_result_are_complete(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "code_eval_calc"))
    fields = r.to_report_fields()
    assert fields["exploitation"]["outcome"] == "verified"
    assert fields["exploitation"]["verifier"] == "code"
    assert "poc" in fields and fields["poc"]["commands"]


# --------------------------------------------------------------------------------------------
# safe variants and false-verification traps
# --------------------------------------------------------------------------------------------

def test_allowlisted_eval_is_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "code_safe_regex"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert r.attempts and all(a.status == 400 and not a.effect_observed for a in r.attempts)


def test_flag_off_handler_with_echoing_error_page_is_not_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "code_unreached"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    # the app answered (500 pages echoing the payload, incl. the unevaluated product expression): status and echo
    # are not evidence and the planned sink was never observed
    assert r.attempts and all(a.status == 500 and not a.sink_observed for a in r.attempts)


def test_calculator_that_multiplies_the_inert_control_does_not_verify_by_arithmetic(tmp_path, monkeypatch):
    root = copy_fixture(tmp_path, "code_calc_echo")
    # restrict the verifier to the arithmetic oracle: the page multiplies "A*B" found ANYWHERE in the input, so the
    # inert control reproduces the effect and the verdict must not be 'verified'
    real = code_module.code_shapes

    def arithmetic_only(kind, site, prefer=None):
        return [s for s in real(kind, site, prefer) if s.family == "arithmetic"]

    monkeypatch.setattr(code_module, "code_shapes", arithmetic_only)
    d, r = verify_one(root)
    assert r.outcome == "inconclusive" and not r.is_verified()
    assert "negative control" in r.reason
    assert any(a.effect_observed for a in r.attempts)


def test_calculator_page_is_still_proven_by_the_marker_oracle(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "code_calc_echo"))
    # first plan (arithmetic) is rejected through its control, the canary-file plan is a sound proof
    assert_causal_proof(r, "canary-file")
    assert len(r.attempts) == 2 and r.attempts[0].effect_observed


# --------------------------------------------------------------------------------------------
# stale evidence
# --------------------------------------------------------------------------------------------

class StaleRun(RunningApp):
    """A running app whose canary dir already holds the exploit marker (stale evidence)."""

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def __init__(self, files: Dict[str, bytes]) -> None:
        self.files = files
        self.sent: List[RequestSpec] = []

    def request(self, spec):
        self.sent.append(spec)
        return HttpResult(status=200)

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return path in self.files

    def read_file(self, path):
        return self.files.get(path)

    def oracle_hits(self, token=None):
        return []

    def oracle_put(self, name, value):
        pass

    def oracle_get(self, name):
        return None

    def oracle_clear(self):
        pass

    def is_running(self):
        return True

    def stop(self):
        pass


def test_pre_existing_marker_discards_the_attempt_before_any_request():
    token = "pysstalemarker0001"
    path = "/canary/%s_code.txt" % token
    plan = ExploitPlan(
        plan_id="p", finding_id="f", family="code-injection", verifier="code", framework="flask",
        sink=SinkTarget(sink_id="f", file="app.py", line=1, call="eval"),
        request=RequestSpec(method="GET", path="/calc", query={"expr": ["x"]}),
        oracle=OracleSpec(kind="canary-file", params={"tokens": [token], "marker_path": path}))
    run = StaleRun({path: token.encode()})        # even a marker carrying the token pre-dates the attempt
    eng = VerificationEngine.__new__(VerificationEngine)
    eng.options = VerifyOptions()
    attempt, observation, outcome, controls = eng._run_plan(CodeVerifier(), plan, run, CanaryFactory(seed=1))
    assert attempt.effect_observed is False and "already exists" in (attempt.error or "")
    assert observation is None and controls == [] and run.sent == []


# --------------------------------------------------------------------------------------------
# replay (fix proof support)
# --------------------------------------------------------------------------------------------

def test_replay_reproduces_on_a_copy_and_not_on_a_fixed_tree(tmp_path):
    root = copy_fixture(tmp_path, "code_eval_calc", "orig")
    d, r = verify_one(root)
    assert_causal_proof(r, "response-contains")
    eng = make_engine(root)
    same = eng.replay(copy_fixture(tmp_path, "code_eval_calc", "copy"), r.plan, d)
    assert same.outcome == "verified" and same.effect_observed
    assert set(r.plan.oracle.params["tokens"]).isdisjoint(same.result.plan.oracle.params["tokens"])
    fixed = copy_fixture(tmp_path, "code_eval_calc", "fixed")
    app = fixed / "app.py"
    app.write_text(app.read_text().replace("result = eval(expr)", "result = int(expr)"))
    after = eng.replay(fixed, r.plan, d)
    assert after.outcome == "not-reproduced" and not after.effect_observed


def test_replay_of_a_marker_plan(tmp_path):
    root = copy_fixture(tmp_path, "code_exec_json", "orig")
    d, r = verify_one(root)
    assert_causal_proof(r, "canary-file")
    eng = make_engine(root)
    again = eng.replay(copy_fixture(tmp_path, "code_exec_json", "copy"), r.plan, d)
    assert again.outcome == "verified"
    assert set(r.plan.oracle.params["tokens"]).isdisjoint(again.result.plan.oracle.params["tokens"])
