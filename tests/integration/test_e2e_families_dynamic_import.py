"""End-to-end: dynamic-import findings through ``VerificationEngine`` + the real Flask adapter + a real
``LocalSandbox``.

Path loaders: the harness plants a harmless canary module in the per-run canary directory; importing it
writes a marker there.  Name importers: the interpreter must really attempt to import the attacker-chosen
name at the planned call.  Allow-listed / confined variants and forged error pages must not verify.
"""
from __future__ import annotations

import pytest

pytest.importorskip("flask")

from test_e2e_families_path import (  # noqa: E402
    assert_not_verified,
    assert_verified,
    ast_descriptor,
    copy_fixture,
    pick,
    scan,
    verify,
    _disposable,  # noqa: F401  (autouse fixture)
)


def build(tmp_path_factory, name, wanted):
    root = copy_fixture(tmp_path_factory, name)
    ds = scan(root)
    picked = {}
    for key, (kind, args) in wanted.items():
        picked[key] = pick(ds, root, *args) if kind == "scan" else ast_descriptor(root, ident=key, **args)
    return root, picked, verify(root, list(picked.values()))


def imp(marker, call, route, **kw):
    kw.setdefault("flow", "join")
    return dict(marker=marker, call=call, route=route, family="dynamic-import", verifier="dynamic_import",
                rule="IMPORT825", **kw)


@pytest.fixture(scope="module")
def path_app(tmp_path_factory):
    return build(tmp_path_factory, "import_vuln_path", {
        "plugin_scan": ("scan", ("# sink: plugin spec", "IMPORT825")),
        "plugin_exec": ("ast", imp("# sink: plugin exec", "exec_module", "/plugin", param="name", index=0)),
        "load_spec": ("ast", imp("# sink: helper spec", "importlib.util.spec_from_file_location", "/load",
                                 param="file", index=1, flow="direct")),
    })


def test_scanner_finding_for_spec_from_file_location_is_verified(path_app):
    _root, picked, results = path_app
    r = results[picked["plugin_scan"].finding_id]
    assert_verified(r, "dynamic_import")
    p = r.plan.oracle.params
    assert r.oracle.kind == "canary-file" and p["mode"] == "import-path"
    assert p["target_path"].endswith("_mod.py") and p["marker_path"].endswith("_imported.txt")
    assert r.plan.shape["payload"] == "absolute"


def test_exec_module_is_verified_through_the_earlier_path_argument(path_app):
    _root, picked, results = path_app
    r = results[picked["plugin_exec"].finding_id]
    assert_verified(r, "dynamic_import")
    assert r.sink_observation.call == "exec_module"          # the module object's repr carried the canary path


def test_direct_path_through_a_helper_is_verified(path_app):
    _root, picked, results = path_app
    r = results[picked["load_spec"].finding_id]
    assert_verified(r, "dynamic_import")
    assert r.plan.request.path == "/load"
    assert r.plan.oracle.params["target_path"].endswith("_mod.py")      # no literal suffix: the value carries .py


@pytest.fixture(scope="module")
def name_app(tmp_path_factory):
    return build(tmp_path_factory, "import_vuln_name", {
        "import_module": ("ast", imp("# sink: import_module", "importlib.import_module", "/mod", flow="direct")),
        "dunder": ("ast", imp("# sink: dunder", "__import__", "/legacy", flow="direct")),
    })


def test_import_module_of_an_attacker_name_is_verified_by_the_interpreters_lookup(name_app):
    _root, picked, results = name_app
    r = results[picked["import_module"].finding_id]
    assert_verified(r, "dynamic_import")
    assert r.oracle.kind == "state-differential" and r.plan.oracle.params["mode"] == "import-name"
    # importlib.import_module raises no audit event: the proof is the interpreter's own error text
    assert "attacker-chosen module name" in r.oracle.detail
    assert any(a.status == 500 for a in r.attempts)             # HTTP 500 alone would never have been enough


def test_dunder_import_with_swallowed_importerror_is_verified_by_the_audit_event(name_app):
    _root, picked, results = name_app
    r = results[picked["dunder"].finding_id]
    assert_verified(r, "dynamic_import")
    assert "imported the attacker-chosen module name" in r.oracle.detail
    assert all(a.status == 200 for a in r.attempts)             # the handler answered 200: not status-driven


@pytest.fixture(scope="module")
def safe_app(tmp_path_factory):
    return build(tmp_path_factory, "import_safe", {
        "allowlist": ("ast", imp("# sink: allow-list", "importlib.import_module", "/mod", flow="direct")),
        "confined_spec": ("ast", imp("# sink: confined spec", "importlib.util.spec_from_file_location", "/load")),
        "confined_exec": ("ast", imp("# sink: confined exec", "exec_module", "/load", index=0)),
        "forged": ("ast", imp("# sink: constant", "importlib.import_module", "/broken", flow="direct")),
        "hidden": ("ast", imp("# sink: hidden", "importlib.import_module", "/hidden", flow="direct")),
    })


@pytest.mark.parametrize("key", ["allowlist", "confined_spec", "confined_exec"])
def test_allowlisted_and_confined_imports_are_not_verified(safe_app, key):
    _root, picked, results = safe_app
    r = results[picked[key].finding_id]
    assert_not_verified(r)
    assert not any(a.effect_observed for a in r.attempts)


def test_forged_no_module_named_page_is_not_verified(safe_app):
    _root, picked, results = safe_app
    r = results[picked["forged"].finding_id]
    assert_not_verified(r)
    assert any(a.status == 500 for a in r.attempts)             # the page forges the interpreter's wording
    assert not any(a.effect_observed for a in r.attempts)


def test_import_behind_a_sandbox_gate_is_not_verified(safe_app):
    _root, picked, results = safe_app
    r = results[picked["hidden"].finding_id]
    assert_not_verified(r)
    assert not any(a.sink_observed for a in r.attempts)
