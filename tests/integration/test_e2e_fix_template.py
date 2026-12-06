"""End-to-end proof for ``fixed-template-with-context``: Flask fixture -> REAL scanner descriptor ->
``VerificationEngine`` (real Flask adapter + real ``LocalSandbox``, ssti verifier with the fresh-operand arithmetic
oracle) -> ``FixEngine`` proposes the operator -> ``prove_fix`` (the six-step sandwich, the project's own pytest
suite included) with the engine's replay as the ``ExploitRunner``.

* ``fix_template_greet``  template concatenated from ``name`` + project tests        -> constant template  -> ``proven``
* ``fix_template_html``   bio with intentional HTML (project tests keep it raw)      -> default escape     -> ``regressed``
                          the same finding with the recipe parameter ``escape=False``  -> ``|safe``          -> ``proven``
* ``fix_template_raw``    the whole template is request data                          -> contract unknowable -> ``no-safe-fix``

The helpers below (``copy_fixture``, ``scan``, ``make_engine``, ``ReplayRunner``, ``verify``, ``prove``...) are shared
with the sibling modules ``test_e2e_fix_{eval_safe,format_values,escape}.py``.  Loopback only; no external network.
"""
from __future__ import annotations

import ast
import json
import shutil
import sys
import warnings
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest

pytest.importorskip("flask")

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules
from pyspector.findings.enrich import descriptors_from_issues
from pyspector.findings.model import FindingDescriptor
from pyspector.fix.engine import FixCandidate, FixEngine, FixProposal
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.fix.operators.base import NoSafeFix
from pyspector.fix.proof import ReplayOutcome as ProofOutcome, prove_fix
from pyspector.fix.tests_runner import HostExecutor, TestsRunner
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"
OPERATOR = "fixed-template-with-context"


# --------------------------------------------------------------------------------------------
# shared harness
# --------------------------------------------------------------------------------------------

def copy_fixture(tmp_path_factory, name: str) -> Path:
    """Copy a fixture OUTSIDE ``tests/fixtures`` (the scanner's default exclusions skip fixtures)."""
    root = tmp_path_factory.mktemp("e2e_" + name) / "proj"
    shutil.copytree(FIXTURES / name, root, ignore=shutil.ignore_patterns("__pycache__"))
    return root


def write_project_tests(root: Path, body: str) -> None:
    """The project's OWN test-suite (step 3 of the sandwich runs it with pytest)."""
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "test_app.py").write_text(
        "import os\nimport sys\n\nsys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
        "from app import app\n\n\n" + body, encoding="utf-8")


def scan(root: Path) -> List[FindingDescriptor]:
    """REAL scan of ``root``; skips when the Rust core does not provide ``semantic_json`` (not driveable)."""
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


def descriptor_for(root: Path, verifier: str) -> FindingDescriptor:
    found = [d for d in scan(root) if d.verifier == verifier and d.classification == "causal"]
    assert len(found) == 1, "expected exactly one %s finding, got %d" % (verifier, len(found))
    return found[0]


def make_engine(root: Path) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=2.0,
                            max_attempts=8,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
    return VerificationEngine(root, options)


class ReplayRunner:
    """``fix.proof.ExploitRunner`` backed by ``VerificationEngine.replay`` (judged by the oracle effect)."""

    def __init__(self, engine: VerificationEngine) -> None:
        self.engine = engine

    def run(self, tree: Path, plan: Any, descriptor: FindingDescriptor) -> ProofOutcome:
        outcome = self.engine.replay(tree, plan, descriptor)
        if outcome.error:
            return ProofOutcome(effect_observed=False, error="%s: %s" % (outcome.error, outcome.result.reason))
        controls = list(outcome.controls or outcome.result.controls)
        return ProofOutcome(effect_observed=bool(outcome.oracle_effect), sink_observed=bool(outcome.sink_observed),
                            controls=controls)


def verify(root: Path, descriptor: FindingDescriptor, oracle_kind: str = "response-contains"):
    """Verify through the real engine; asserts the causal proof (effect + controls + sink binding)."""
    engine = make_engine(root)
    verification = engine.verify([descriptor])[descriptor.finding_id]
    assert verification.outcome == "verified", "%s: %s" % (verification.outcome, verification.reason)
    assert verification.is_verified() and not verification.proof_errors()
    assert verification.oracle is not None and verification.oracle.kind == oracle_kind and verification.oracle.observed
    so = verification.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary
    kinds = {c.kind: c for c in verification.controls}
    assert kinds["negative"].passed and not kinds["negative"].effect_observed and kinds["legitimate"].passed
    return engine, verification


class Recipes:
    """A minimal recipe provider: a stable recipe that selects ``operator`` with typed ``params``."""

    def __init__(self, operator: str, params: Dict[str, Any], recipe_id: str = "fix-0000000000000001") -> None:
        self.candidate = FixCandidate(operator=operator, params=params, recipe_id=recipe_id, maturity="stable")

    def fix_candidates(self, descriptor: FindingDescriptor) -> List[FixCandidate]:
        return [self.candidate]


def prove(root: Path, descriptor: FindingDescriptor, engine, verification, proposal: FixProposal, work: Path):
    work.mkdir(parents=True, exist_ok=True)
    tests = TestsRunner(HostExecutor(allow_host=True), python=sys.executable, timeout_s=120)
    return prove_fix(root, descriptor, verification, proposal, ReplayRunner(engine), tests, work_dir=work)


def assert_proven(result, operator: str) -> None:
    assert result.outcome == "proven", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps] == list(PROOF_SANDWICH_STEPS)
    assert all(s.passed for s in result.steps) and not result.proof_errors()
    assert result.benign_status is not None and 200 <= result.benign_status < 400
    assert result.operator == operator and result.diff
    tests_step = result.steps[2]
    assert tests_step.data.get("framework") == "pytest" and tests_step.data.get("passed") is True


@pytest.fixture(autouse=True)
def _disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def fixed_copy(root: Path, proposal: FixProposal, dest: Path) -> Path:
    shutil.copytree(root, dest, ignore=shutil.ignore_patterns("__pycache__"))
    proposal.apply_to(dest)
    return dest


# --------------------------------------------------------------------------------------------
# project tests of the fixtures
# --------------------------------------------------------------------------------------------

GREET_TESTS = '''def test_default_greeting():
    body = app.test_client().get("/greet").get_data(as_text=True)
    assert body == "<h1>Hello world</h1><p>welcome</p>"


def test_named_greeting_keeps_the_motd():
    body = app.test_client().get("/greet?name=Ann").get_data(as_text=True)
    assert body == "<h1>Hello Ann</h1><p>welcome</p>"
'''

HTML_TESTS = '''def test_bio_keeps_basic_html():
    body = app.test_client().get("/card?bio=%3Cb%3Ehi%3C/b%3E").get_data(as_text=True)
    assert "<div class='card'><b>hi</b></div>" in body


def test_default_bio():
    assert "nothing yet" in app.test_client().get("/card").get_data(as_text=True)
'''


# --------------------------------------------------------------------------------------------
# fix_template_greet: proven
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def greet(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_template_greet")
    write_project_tests(root, GREET_TESTS)
    descriptor = descriptor_for(root, "ssti")
    engine, verification = verify(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    return root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_greet")


def test_greet_is_verified_by_the_real_ssti_verifier(greet):
    _root, descriptor, _engine, verification, _proposal, _work = greet
    assert descriptor.rule_id == "SSTI001" and verification.plan.verifier == "ssti"
    assert verification.plan.shape["state"] == "text"


def test_greet_fix_proposes_a_constant_template_with_context(greet):
    _root, _d, _engine, _verification, proposal, _work = greet
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    assert '+    page = "<h1>Hello {{ name }}</h1><p>{{ motd }}</p>"' in proposal.diff
    assert '+    return render_template_string(page, motd="welcome", name=name)' in proposal.diff
    assert "import pyspector" not in proposal.diff and "from pyspector" not in proposal.diff


def test_greet_fix_is_proven_by_the_full_sandwich(greet):
    root, descriptor, engine, verification, proposal, work = greet
    before = (root / "app.py").read_bytes()
    result = prove(root, descriptor, engine, verification, proposal, work)
    assert_proven(result, OPERATOR)
    assert result.to_report_fields()["fix"]["outcome"] == "proven"
    assert (root / "app.py").read_bytes() == before                     # the scanned tree is never modified
    assert list(work.iterdir()) == []                                   # every temp tree is removed


def test_greet_fixed_tree_blocks_the_exploit_and_keeps_the_legitimate_request(greet, tmp_path):
    root, descriptor, engine, verification, proposal, _work = greet
    fixed = fixed_copy(root, proposal, tmp_path / "fixed")
    after = ReplayRunner(engine).run(fixed, verification.plan, descriptor)
    assert after.error is None and after.effect_observed is False
    assert {c.kind for c in after.controls} == {"negative", "legitimate"} and all(c.passed for c in after.controls)
    legit = next(c for c in after.controls if c.kind == "legitimate")
    assert legit.status == 200


def test_greet_reverifying_the_patched_tree_does_not_verify(greet, tmp_path):
    root, _descriptor, _engine, _verification, proposal, _work = greet
    fixed = fixed_copy(root, proposal, tmp_path / "fixed2")
    # whatever the scanner still reports on the fixed tree (it may keep flagging the call), nothing verifies
    for descriptor in [d for d in scan(fixed) if d.verifier == "ssti" and d.classification == "causal"]:
        result = make_engine(fixed).verify([descriptor])[descriptor.finding_id]
        assert result.outcome != "verified", result.reason


# --------------------------------------------------------------------------------------------
# fix_template_html: the default escaping regresses a legitimate behaviour; escape=False preserves it
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def html(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_template_html")
    write_project_tests(root, HTML_TESTS)
    descriptor = descriptor_for(root, "ssti")
    engine, verification = verify(root, descriptor)
    return root, descriptor, engine, verification, tmp_path_factory.mktemp("work_html")


def test_html_default_escaping_breaks_the_projects_tests_and_is_regressed(html):
    root, descriptor, engine, verification, work = html
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal) and proposal.operator == OPERATOR
    assert '{{ bio }}' in proposal.diff and "|safe" not in proposal.diff
    result = prove(root, descriptor, engine, verification, proposal, work)
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps][-1] == "build-and-tests" and not result.steps[-1].passed
    assert "tests fail after the fix" in result.reason
    assert result.proof_errors()                              # never reported as proven
    assert result.to_report_fields()["fix"]["outcome"] == "regressed"


def test_html_recipe_parameter_escape_false_preserves_the_behaviour_and_is_proven(html):
    root, descriptor, engine, verification, work = html
    proposal = FixEngine().propose(root, descriptor, verification, Recipes(OPERATOR, {"escape": False}))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.params == {"escape": False} and proposal.recipe is not None and proposal.recipe.id.startswith("fix-")
    assert "{{ bio|safe }}" in proposal.diff
    result = prove(root, descriptor, engine, verification, proposal, work)
    assert_proven(result, OPERATOR)


def test_html_recipe_with_an_invalid_parameter_is_rejected_not_applied(html):
    root, descriptor, _engine, verification, _work = html
    proposal = FixEngine().propose(root, descriptor, verification, Recipes(OPERATOR, {"escape": "yes", "code": "x"}))
    assert isinstance(proposal, FixProposal)                  # the bad recipe was dropped, the native operator ran
    assert proposal.params == {"escape": True} and proposal.recipe is None
    assert [r.role for r in proposal.rejected_recipes] == ["rejected"]


# --------------------------------------------------------------------------------------------
# fix_template_raw: verified, but no constant template exists
# --------------------------------------------------------------------------------------------

def test_raw_template_is_verified_and_reported_as_no_safe_fix(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_template_raw")
    descriptor = descriptor_for(root, "ssti")
    _engine, verification = verify(root, descriptor)
    result = FixEngine().propose(root, descriptor, verification)
    assert isinstance(result, NoSafeFix)
    assert "not built from constant text" in result.reason or "no constant template" in result.reason
    fix = FixEngine.no_safe_fix_result(descriptor, result)
    assert fix.outcome == "no-safe-fix" and fix.to_report_fields()["fix"]["outcome"] == "no-safe-fix"
    assert fix.proof_errors()                                 # a refusal can never be mistaken for a proven fix
