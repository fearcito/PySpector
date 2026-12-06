"""End-to-end proof of the ``dynamic-attribute-allowlist`` operator: real scanner finding -> ``VerificationEngine``
(instrumented Flask app, local sandbox, state read-back / attribute-probe oracles) -> ``FixEngine.propose`` ->
``prove_fix`` (six-step sandwich, the engine's replay) -> ``proven``; the privilege attribute that the default
fix leaves unselectable but a project legitimately updates (``regressed`` through its tests and through a
legitimate control); an attribute list nobody declared (``no-safe-fix``).  Loopback only."""
from __future__ import annotations

import shutil
import textwrap

import pytest

pytest.importorskip("flask")

from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators.base import NoSafeFix
from pyspector.verify.models import ControlSpec, RequestSpec
from test_e2e_families_path import (  # noqa: E402
    _disposable,  # noqa: F401  (autouse fixture)
    assert_verified,
    copy_fixture,
    make_engine,
    pick,
    scan,
    verify,
)
from test_e2e_fix_path_confine import assert_proven, digests, load_app_module, prove

OPERATOR = "dynamic-attribute-allowlist"


@pytest.fixture(scope="module")
def setattr_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_attr_setattr")
    descriptor = pick(scan(root), root, "# sink", "SETATTR831")
    result = verify(root, [descriptor])[descriptor.finding_id]
    assert_verified(result, "attribute")
    return root, descriptor, result


def test_mass_assignment_is_fixed_with_the_class_attributes_and_proven(setattr_app, tmp_path):
    root, descriptor, verification = setattr_app
    assert verification.oracle.kind == "state-differential"
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", operator=OPERATOR)
    assert_proven(result, proposal, OPERATOR, "_safe_setattr")
    assert '_safe_setattr(("nickname", "bio"), profile, field, value)' in proposal.diff
    assert result.benign_status == 200


def test_fixed_profile_still_updates_public_fields_and_protects_the_privilege_flag(setattr_app, tmp_path):
    root, descriptor, verification = setattr_app
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal)
    copy = tmp_path / "copy"
    shutil.copytree(root, copy, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    proposal.apply_to(copy)
    module = load_app_module(copy / "app.py", "fix_attr_setattr_app")
    try:
        client = module.app.test_client()
        assert client.post("/profile/update", data={"field": "bio", "value": "hello"}).status_code == 200
        assert client.post("/profile/update", data={"field": "is_admin", "value": "1"}).status_code == 500
        assert client.post("/profile/update", data={"field": "brand_new", "value": "1"}).status_code == 500
        state = client.get("/profile").get_json()
        assert state == {"nickname": "guest", "bio": "hello", "is_admin": False}
    finally:
        import sys
        sys.modules.pop("fix_attr_setattr_app", None)


PROJECT_TEST = textwrap.dedent('''
    from app import app


    def test_public_update():
        client = app.test_client()
        assert client.post("/profile/update", data={"field": "bio", "value": "x"}).status_code == 200


    def test_the_admin_console_promotes_users_on_purpose():
        client = app.test_client()
        assert client.post("/profile/update", data={"field": "is_admin", "value": "1"}).status_code == 200
    ''')


def test_a_project_that_updates_the_privilege_flag_on_purpose_makes_the_fix_regressed(setattr_app, tmp_path_factory,
                                                                                       tmp_path):
    root, descriptor, verification = setattr_app
    project = tmp_path_factory.mktemp("e2e_attr_tests") / "proj"
    shutil.copytree(root, project, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    (project / "test_profile.py").write_text(PROJECT_TEST, encoding="utf-8")
    proposal, result = prove(project, descriptor, verification, tmp_path / "work", engine=make_engine(project),
                             operator=OPERATOR)
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert "the project's tests fail after the fix" in result.reason and not result.is_proven()


def test_a_legitimate_control_on_the_privilege_flag_makes_the_fix_regressed(setattr_app, tmp_path):
    root, descriptor, verification = setattr_app
    control = ControlSpec(name="promote", kind="legitimate", expect_status=[200], request=RequestSpec(
        method="POST", path="/profile/update", form={"field": ["is_admin"], "value": ["1"]}, encoding="form"))
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", controls=[control], operator=OPERATOR)
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert "controls broke after the fix" in result.reason and "promote" in result.reason


def test_allowing_the_privilege_flag_by_recipe_parameter_keeps_that_legitimate_use(setattr_app, tmp_path):
    """The recipe-selectable ``exclude_sensitive=false`` is the explicit opt-in for projects that need it."""
    root, descriptor, verification = setattr_app
    from pyspector.fix.proof import prove_fix
    from pyspector.fix.tests_runner import TestsRunner
    from pyspector.verify.pipeline import EngineExploitRunner
    proposal = FixEngine().propose(root, descriptor, verification, _Recipes({"exclude_sensitive": False}))
    assert isinstance(proposal, FixProposal) and proposal.params["exclude_sensitive"] is False
    assert '("nickname", "bio", "is_admin")' in proposal.diff
    control = ControlSpec(name="promote", kind="legitimate", expect_status=[200], request=RequestSpec(
        method="POST", path="/profile/update", form={"field": ["is_admin"], "value": ["1"]}, encoding="form"))
    work = tmp_path / "work"
    work.mkdir()
    result = prove_fix(root, descriptor, verification, proposal, EngineExploitRunner(make_engine(root)),
                       TestsRunner(), controls=[control], work_dir=work)
    assert_proven(result, proposal, OPERATOR, "_safe_setattr")


class _Recipes:
    """A recipe provider that selects the operator with typed parameters (what a stable recipe can do)."""

    def __init__(self, params):
        self.params = params

    def fix_candidates(self, descriptor):
        from pyspector.fix.engine import FixCandidate
        return [FixCandidate(operator=OPERATOR, params=dict(self.params), recipe_id="recipe-test", maturity="stable")]


@pytest.fixture(scope="module")
def getattr_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_attr_getattr")
    descriptor = pick(scan(root), root, "# sink", "GETATTR828")
    result = verify(root, [descriptor])[descriptor.finding_id]
    assert_verified(result, "attribute")
    return root, descriptor, result


def test_attribute_read_over_a_request_namespace_is_fixed_with_the_visible_constant_and_proven(getattr_app, tmp_path):
    root, descriptor, verification = getattr_app
    assert verification.oracle.kind == "attribute-probe"
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", operator=OPERATOR)
    assert_proven(result, proposal, OPERATOR, "_safe_getattr")
    assert '_safe_getattr(ALLOWED_FIELDS, ns, field, "n/a")' in proposal.diff
    assert result.benign_status == 200


def test_an_undeclared_attribute_list_is_refused_not_guessed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_attr_namespace")
    descriptor = pick(scan(root), root, "# sink", "GETATTR828")
    before = digests(root)
    result = FixEngine().propose(root, descriptor)
    assert isinstance(result, NoSafeFix) and "no attribute allowlist can be established" in result.reason
    assert FixEngine.no_safe_fix_result(descriptor, result).outcome == "no-safe-fix"
    assert digests(root) == before
