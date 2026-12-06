"""End-to-end proof for ``safe-format-values``: Flask fixture -> REAL scanner descriptor -> ``VerificationEngine``
(real Flask adapter + real ``LocalSandbox``, fmt verifier: a format field reading ``__class__.__name__`` laid out in
a per-run width) -> ``FixEngine`` proposes the operator -> ``prove_fix`` (six-step sandwich, the project's own
pytest suite included) with the engine's replay as the ``ExploitRunner``.

* ``fix_format_banner`` the whole format string is request data        -> ``_safe_format`` (plain fields) -> ``proven``
* ``fix_format_concat`` request value concatenated into a format string -> brace-escaping                   -> ``proven``
* ``fix_format_attr``   the project's checks use ``{user.name}``         -> tests break                      -> ``regressed``

Loopback only; no external network.  Helpers are shared with ``test_e2e_fix_template.py``.
"""
from __future__ import annotations

import pytest

pytest.importorskip("flask")

from pyspector.fix.engine import FixEngine, FixProposal
from test_e2e_fix_template import (  # noqa: F401  (shared harness; the autouse fixture must exist in this module)
    ReplayRunner,
    _disposable,
    assert_proven,
    copy_fixture,
    descriptor_for,
    fixed_copy,
    prove,
    verify,
    write_project_tests,
)

OPERATOR = "safe-format-values"

BANNER_TESTS = '''def test_default_banner():
    assert app.test_client().get("/banner").get_data(as_text=True) == "Welcome alice"


def test_custom_templates_with_plain_fields_work():
    client = app.test_client()
    assert client.get("/banner?template=Hi {name}!").get_data(as_text=True) == "Hi alice!"
    assert client.get("/banner?template={name!r}").get_data(as_text=True) == "'alice'"
'''

CONCAT_TESTS = '''def test_note():
    assert app.test_client().get("/note?msg=ping").get_data(as_text=True) == "Note for alice: ping"


def test_default_note():
    assert app.test_client().get("/note").get_data(as_text=True) == "Note for alice: hello"
'''

ATTR_TESTS = '''def test_attribute_fields_are_a_feature():
    assert app.test_client().get("/badge?template=Hi {user.name}").get_data(as_text=True) == "Hi alice"
'''


# --------------------------------------------------------------------------------------------
# the format string IS request data: plain-field formatter
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def banner(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_format_banner")
    write_project_tests(root, BANNER_TESTS)
    descriptor = descriptor_for(root, "fmt")
    engine, verification = verify(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    return root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_banner")


def test_banner_is_verified_by_the_real_fmt_verifier(banner):
    _root, descriptor, _engine, verification, _proposal, _work = banner
    assert descriptor.rule_id == "FORMAT864" and verification.plan.verifier == "fmt"
    assert verification.plan.shape["family"] == "format-field"


def test_banner_fix_proposes_the_plain_field_formatter(banner):
    _root, _d, _engine, _verification, proposal, _work = banner
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    assert '+    return _safe_format(template, (), {"name": "alice"})' in proposal.diff
    assert "+def _safe_format(template, args, mapping):" in proposal.diff
    assert "import pyspector" not in proposal.diff and "from pyspector" not in proposal.diff


def test_banner_fix_is_proven_by_the_full_sandwich(banner):
    root, descriptor, engine, verification, proposal, work = banner
    before = (root / "app.py").read_bytes()
    result = prove(root, descriptor, engine, verification, proposal, work)
    assert_proven(result, OPERATOR)
    assert (root / "app.py").read_bytes() == before
    assert list(work.iterdir()) == []


def test_banner_fixed_tree_blocks_the_exploit_and_keeps_the_legitimate_request(banner, tmp_path):
    root, descriptor, engine, verification, proposal, _work = banner
    fixed = fixed_copy(root, proposal, tmp_path / "fixed")
    after = ReplayRunner(engine).run(fixed, verification.plan, descriptor)
    assert after.error is None and after.effect_observed is False
    assert all(c.passed for c in after.controls)
    assert next(c for c in after.controls if c.kind == "legitimate").status == 200


# --------------------------------------------------------------------------------------------
# constant format string + request value: brace escaping
# --------------------------------------------------------------------------------------------

def test_concat_value_is_brace_escaped_and_proven(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_format_concat")
    write_project_tests(root, CONCAT_TESTS)
    descriptor = descriptor_for(root, "fmt")
    engine, verification = verify(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert '+    return ("Note for {owner}: " + _escape_format_braces(msg)).format(owner="alice")' in proposal.diff
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_concat"))
    assert_proven(result, OPERATOR)


# --------------------------------------------------------------------------------------------
# a legitimate behaviour the operator cannot see
# --------------------------------------------------------------------------------------------

def test_attribute_fields_in_the_projects_tests_make_the_fix_regressed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_format_attr")
    write_project_tests(root, ATTR_TESTS)
    descriptor = descriptor_for(root, "fmt")
    engine, verification = verify(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal) and proposal.operator == OPERATOR
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_attr"))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert result.steps[-1].name == "build-and-tests" and not result.steps[-1].passed
    assert result.proof_errors() and result.to_report_fields()["fix"]["outcome"] == "regressed"
