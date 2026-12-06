"""End-to-end: file-operation findings (write / delete / mkdir / symlink / cookie-jar file / read) through
``VerificationEngine`` + the real Flask adapter + a real ``LocalSandbox``.

The harness creates canary victims/secrets inside the per-run canary directory; a vulnerable handler must
write/delete/create/link/load a path OUTSIDE its intended root *there*.  Safe variants and false-verification
traps (a 500 page echoing the name, writes that never carry the payload, handlers that skip the sink) must
not verify.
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
    """``wanted``: key -> (kind, args): ``('scan', (marker, rule))`` or ``('ast', kwargs)``."""
    root = copy_fixture(tmp_path_factory, name)
    ds = scan(root)
    picked = {}
    for key, (kind, args) in wanted.items():
        if kind == "scan":
            picked[key] = pick(ds, root, *args)
        else:
            picked[key] = ast_descriptor(root, ident=key, **args)
    return root, picked, verify(root, list(picked.values()))


@pytest.fixture(scope="module")
def write_app(tmp_path_factory):
    return build(tmp_path_factory, "fileops_vuln_write", {
        "save": ("scan", ("# sink: save", "PATH813")),
        "append": ("scan", ("# sink: append", "OPEN1149")),
    })


def test_write_text_outside_the_root_is_verified(write_app):
    _root, picked, results = write_app
    r = results[picked["save"].finding_id]
    assert_verified(r, "fileops")
    assert r.oracle.kind == "canary-file" and r.plan.oracle.params["mode"] == "write"
    assert r.plan.oracle.params["target_path"].startswith(r.plan.oracle.params["canary_dir"])


def test_open_for_append_with_a_literal_suffix_is_verified_by_the_path_verifier(write_app):
    _root, picked, results = write_app
    r = results[picked["append"].finding_id]
    assert_verified(r, "path")                                   # catalog verifier of OPEN1149 ...
    assert r.plan.oracle.params["mode"] == "write"              # ... delegating to the file-operation oracle
    assert r.plan.oracle.params["target_path"].endswith("_w.log")


@pytest.fixture(scope="module")
def remove_app(tmp_path_factory):
    return build(tmp_path_factory, "fileops_vuln_remove", {
        "delete": ("scan", ("# sink: delete", "PATH813")),
        "mkdir": ("scan", ("# sink: mkdir", "PATH813")),
    })


def test_unlink_deletes_a_harness_victim_outside_the_root(remove_app):
    _root, picked, results = remove_app
    r = results[picked["delete"].finding_id]
    assert_verified(r, "fileops")
    p = r.plan.oracle.params
    assert p["mode"] == "delete" and p["receipt_path"] and r.oracle.observed
    assert any(e["path"] == p["target_path"] for e in p["seed"])      # the victim was created by the harness


def test_makedirs_outside_the_root_is_verified(remove_app):
    _root, picked, results = remove_app
    r = results[picked["mkdir"].finding_id]
    assert_verified(r, "fileops")
    assert r.plan.oracle.params["mode"] == "mkdir"


@pytest.fixture(scope="module")
def link_app(tmp_path_factory):
    return build(tmp_path_factory, "fileops_vuln_link", {
        "target": ("scan", ("# sink: target", "SYMLINK816")),
        "name": ("ast", dict(marker="# sink: name", call="os.symlink", route="/alias", family="symlink",
                             verifier="fileops", rule="SYMLINK816", index=1, flow="join")),
    })


def test_symlink_with_attacker_target_points_at_the_canary_secret(link_app):
    _root, picked, results = link_app
    r = results[picked["target"].finding_id]
    assert_verified(r, "fileops")
    p = r.plan.oracle.params
    assert p["role"] == "src" and p["link_path"] == "./links/current"      # resolved statically from __file__
    assert "link" in r.oracle.detail and "points at" in r.oracle.detail


def test_symlink_with_attacker_link_name_creates_the_link_in_the_canary_dir(link_app):
    _root, picked, results = link_app
    r = results[picked["name"].finding_id]
    assert_verified(r, "fileops")
    assert r.plan.oracle.params["role"] == "dst"


@pytest.fixture(scope="module")
def cookie_app(tmp_path_factory):
    return build(tmp_path_factory, "fileops_cookie", {
        "load": ("scan", ("# sink: load", "COOKIE_FILE001")),
        "save": ("ast", dict(marker="# sink: save", call="LWPCookieJar", route="/export", family="cookie-file",
                             verifier="fileops", rule="COOKIE_FILE001", flow="join")),
        "safe": ("ast", dict(marker="# sink: safe", call="MozillaCookieJar", route="/safe", family="cookie-file",
                             verifier="fileops", rule="COOKIE_FILE001", flow="direct")),
    })


def test_cookie_jar_load_of_an_attacker_path_is_verified(cookie_app):
    _root, picked, results = cookie_app
    r = results[picked["load"].finding_id]
    assert_verified(r, "fileops")
    assert "LoadError" in r.oracle.detail                         # the jar module parsed the harness file
    assert r.plan.oracle.params["seed_content"].startswith("# PySpector canary")


def test_cookie_jar_save_to_an_attacker_path_is_verified(cookie_app):
    _root, picked, results = cookie_app
    r = results[picked["save"].finding_id]
    assert_verified(r, "fileops")
    assert "rewritten" in r.oracle.detail


def test_cookie_jar_with_basename_confinement_is_not_verified(cookie_app):
    _root, picked, results = cookie_app
    r = results[picked["safe"].finding_id]
    assert_not_verified(r)


@pytest.fixture(scope="module")
def safe_app(tmp_path_factory):
    return build(tmp_path_factory, "fileops_safe", {
        "secure": ("ast", dict(marker="# sink: secure", call="write_text", route="/save", family="file-operation",
                               verifier="fileops", rule="PATH813", receiver=True, flow="direct")),
        "allowlist": ("scan", ("# sink: allow-list", "PATH813")),
        "confined": ("ast", dict(marker="# sink: confined", call="os.makedirs", route="/mkdir",
                                 family="file-operation", verifier="fileops", rule="PATH813", flow="direct")),
        "echo": ("ast", dict(marker="# sink: constant", call="write_text", route="/echo", family="file-operation",
                             verifier="fileops", rule="PATH813", receiver=True, flow="direct")),
        "hidden": ("scan", ("# sink: hidden", "PATH813")),
    })


@pytest.mark.parametrize("key", ["secure", "allowlist", "confined"])
def test_safe_file_operations_are_not_reproduced(safe_app, key):
    _root, picked, results = safe_app
    r = results[picked[key].finding_id]
    assert r.outcome == "not-reproduced", (r.outcome, r.reason)
    assert r.attempts and not any(a.effect_observed for a in r.attempts)


def test_secure_filename_still_carries_the_payload_to_the_sink_but_stays_in_the_root(safe_app):
    _root, picked, results = safe_app
    r = results[picked["secure"].finding_id]
    assert any(a.sink_observed for a in r.attempts)             # the sink saw the sanitised value ...
    assert not any(a.effect_observed for a in r.attempts)       # ... which never reached the canary directory


def test_constant_path_write_behind_an_echoing_500_page_is_not_verified(safe_app):
    _root, picked, results = safe_app
    r = results[picked["echo"].finding_id]
    assert_not_verified(r)
    assert any(a.status == 500 for a in r.attempts)


def test_sink_skipped_without_the_sandbox_gate_is_not_verified(safe_app):
    _root, picked, results = safe_app
    r = results[picked["hidden"].finding_id]
    assert_not_verified(r)
    assert not any(a.sink_observed for a in r.attempts)
