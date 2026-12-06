"""End-to-end proof of the ``import-allowlist`` operator: real scanner/AST descriptor -> ``VerificationEngine``
(instrumented Flask app, local sandbox, canary module / import-attempt oracle) -> ``FixEngine.propose`` ->
``prove_fix`` (six-step sandwich with the engine's replay) -> ``proven``; a project whose own use of the
import is broader than the visible registry (``regressed``, through its tests and through a legitimate
control), and a module name without any visible contract (``no-safe-fix``).  Loopback only."""
from __future__ import annotations

import shutil
import textwrap

import pytest

pytest.importorskip("flask")

from pyspector.fix.engine import FixEngine
from pyspector.fix.operators.base import NoSafeFix
from pyspector.verify.models import ControlSpec, RequestSpec
from test_e2e_families_path import (  # noqa: E402
    _disposable,  # noqa: F401  (autouse fixture)
    assert_verified,
    ast_descriptor,
    copy_fixture,
    make_engine,
    verify,
)
from test_e2e_fix_path_confine import assert_proven, digests, prove

OPERATOR = "import-allowlist"


def imp(marker, call, route, **kw):
    kw.setdefault("flow", "join")
    return dict(marker=marker, call=call, route=route, family="dynamic-import", verifier="dynamic_import",
                rule="IMPORT825", **kw)


@pytest.fixture(scope="module")
def name_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_import_name")
    descriptor = ast_descriptor(root, **imp("# sink", "importlib.import_module", "/mod", flow="direct"))
    result = verify(root, [descriptor])[descriptor.finding_id]
    assert_verified(result, "dynamic_import")
    return root, descriptor, result


def test_import_of_an_attacker_module_name_is_fixed_with_the_visible_registry_and_proven(name_app, tmp_path):
    root, descriptor, verification = name_app
    assert verification.plan.oracle.params["mode"] == "import-name"
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", operator=OPERATOR)
    assert_proven(result, proposal, OPERATOR, "_allow_import")
    assert "importlib.import_module(_allow_import(name, PLUGINS))" in proposal.diff
    assert result.benign_status == 200                          # the registry's own default ("json") still imports


def test_a_registry_that_is_narrower_than_the_projects_real_use_makes_the_fix_regressed(name_app, tmp_path_factory,
                                                                                         tmp_path):
    root, descriptor, verification = name_app
    project = tmp_path_factory.mktemp("e2e_import_tests") / "proj"
    shutil.copytree(root, project, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    (project / "test_plugins.py").write_text(textwrap.dedent('''
        from app import load_plugin


        def test_registered_plugin_loads():
            assert load_plugin("json").__name__ == "json"


        def test_the_project_also_loads_sqlite_on_purpose():
            assert load_plugin("sqlite3").__name__ == "sqlite3"
        '''), encoding="utf-8")
    proposal, result = prove(project, descriptor, verification, tmp_path / "work", engine=make_engine(project),
                             operator=OPERATOR)
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert "the project's tests fail after the fix" in result.reason and not result.is_proven()


def test_a_legitimate_control_outside_the_registry_makes_the_fix_regressed(name_app, tmp_path):
    root, descriptor, verification = name_app
    control = ControlSpec(name="sqlite", kind="legitimate", expect_status=[200],
                          request=RequestSpec(path="/mod", query={"name": ["sqlite3"]}))
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", controls=[control], operator=OPERATOR)
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert "controls broke after the fix" in result.reason and "sqlite" in result.reason


@pytest.fixture(scope="module")
def plugin_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_import_plugin")
    spec = ast_descriptor(root, **imp("# sink: spec", "importlib.util.spec_from_file_location", "/plugin",
                                      param="name", index=1))
    exec_ = ast_descriptor(root, ident="exec", **imp("# sink: exec", "exec_module", "/plugin", param="name", index=0))
    results = verify(root, [spec, exec_])
    for d in (spec, exec_):
        assert_verified(results[d.finding_id], "dynamic_import")
    return root, {"spec": spec, "exec": exec_}, results


@pytest.mark.parametrize("which", ["spec", "exec"])
def test_plugin_file_loader_is_confined_to_plain_file_names_and_proven(plugin_app, which, tmp_path):
    root, picked, results = plugin_app
    descriptor = picked[which]
    proposal, result = prove(root, descriptor, results[descriptor.finding_id], tmp_path / "work", operator=OPERATOR)
    # (the plugin family's legitimate control is a token-like name with no plugin file: any HTTP answer is fine)
    assert_proven(result, proposal, OPERATOR, "_import_segment", benign_ok=(200, 600))
    assert '_import_segment(name, True) + ".py"' in proposal.diff


def test_fixed_plugin_app_still_loads_plugins_and_rejects_traversal(plugin_app, tmp_path):
    from pyspector.fix.engine import FixProposal
    from test_e2e_fix_path_confine import load_app_module
    root, picked, results = plugin_app
    proposal = FixEngine().propose(root, picked["spec"], results[picked["spec"].finding_id])
    assert isinstance(proposal, FixProposal)
    copy = tmp_path / "copy"
    shutil.copytree(root, copy, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    (copy / "evil.py").write_text("raise SystemExit('the attacker module was executed')\n")
    proposal.apply_to(copy)
    import sys
    module = load_app_module(copy / "app.py", "fix_import_plugin_app")
    try:
        client = module.app.test_client()
        ok = client.get("/plugin?name=hello")
        assert ok.status_code == 200 and b"hello plugin" in ok.data
        for attack in ("../evil", str(copy / "evil"), "hello/../../evil"):
            assert client.get("/plugin", query_string={"name": attack}).status_code == 500, attack
    finally:
        sys.modules.pop("fix_import_plugin_app", None)


def test_a_module_name_without_a_visible_contract_is_refused(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_import_refuse")
    descriptor = ast_descriptor(root, **imp("# sink", "importlib.import_module", "/mod", flow="direct"))
    before = digests(root)
    result = FixEngine().propose(root, descriptor)
    assert isinstance(result, NoSafeFix) and "module contract is unknown" in result.reason
    assert FixEngine.no_safe_fix_result(descriptor, result).outcome == "no-safe-fix"
    assert digests(root) == before
