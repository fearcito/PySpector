"""Regression tests for the evolve / promotion / push-guard / release review findings."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pyspector.evolve import attestation as att_mod
from pyspector.evolve import gitpush
_REPO = Path(__file__).resolve().parents[2]
from test_evolve_gitpush import env  # noqa: F401  (fixture)


def _recipe_files(env_):
    return sorted((env_.corpus).rglob("recipes/*/*.json"))


def test_attestation_binds_the_earned_state_not_only_the_content(env):  # noqa: F811
    """BLOCKER: an edit of maturity/gates/stats/evidence after review kept the attestation valid."""
    attestation, _ = env.promote_new()
    files = [f for f in _recipe_files(env) if f.stat().st_mtime >= 0]
    target = None
    for f in files:
        data = json.loads(f.read_text())
        if data.get("stats") is not None and data.get("id") in {r["id"] for r in attestation["recipes"]}:
            target = (f, data)
            break
    assert target is not None
    path, data = target
    data["stats"] = dict(data["stats"], matched=int(data["stats"].get("matched", 0)) + 40,
                         attempted=int(data["stats"].get("attempted", 0)) + 40)       # fabricated aggregates
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    with pytest.raises(gitpush.PublishRefused) as info:
        env.publish(attestation, dry_run=True)
    assert info.value.code == "attestation-invalid" and "recipe-state-mismatch" in info.value.detail


def test_unmodified_promoted_state_still_publishes(env):  # noqa: F811
    attestation, _ = env.promote_new()
    assert env.publish(attestation, dry_run=True).ok


def test_an_attestation_without_a_state_digest_is_refused_for_publishing(env):  # noqa: F811
    attestation, _ = env.promote_new()
    stripped = json.loads(json.dumps(attestation))
    for entry in stripped["recipes"]:
        entry.pop("state_sha256", None)
    stripped.pop("signature", None)
    with pytest.raises(gitpush.PublishRefused) as info:
        env.publish(stripped, dry_run=True)
    assert "recipe-state-missing" in info.value.detail


def test_seal_state_resigns_with_a_key():
    recipe = {"id": "0" * 16, "kind": "fix", "maturity": "candidate", "stats": {"matched": 1}, "applicability": {}}
    att = {"recipes": [{"id": "0" * 16, "kind": "fix", "sha256": "a" * 64}], "schema_version": 1}
    sealed = att_mod.seal_state(att, [recipe], key=b"k" * 32)
    assert sealed["recipes"][0]["state_sha256"] == att_mod.recipe_state_sha256(recipe)
    assert sealed["signature"]["value"] == att_mod.sign(sealed, b"k" * 32)


@pytest.mark.parametrize("url", [
    "https://127.0.0.1:9#@github.com/satoridev01/PySpector",
    "https://evil.example?@github.com/satoridev01/PySpector.git",
    "https://evil.example/x#@github.com/satoridev01/PySpector",
    "https://a:b@c#@github.com/satoridev01/PySpector",
    "ssh://evil.example#@github.com/satoridev01/PySpector",
    "https://github.com@evil.example/satoridev01/PySpector",
])
def test_remote_url_guard_rejects_authority_confusion(url):
    assert gitpush.remote_url_allowed(url) is False


@pytest.mark.parametrize("url", [
    "https://github.com/satoridev01/PySpector", "https://github.com/satoridev01/PySpector.git",
    "https://x-access-token:abc123@github.com/satoridev01/PySpector.git", "https://user@github.com/satoridev01/PySpector",
    "git@github.com:satoridev01/PySpector.git", "ssh://git@github.com/satoridev01/PySpector",
])
def test_remote_url_guard_still_accepts_the_real_remote(url):
    assert gitpush.remote_url_allowed(url) is True


# --------------------------------------------------------------------------------------------
# corpus manifest is a closed document; oversized recipe values cannot freeze the loader
# --------------------------------------------------------------------------------------------

def test_manifest_with_extra_keys_is_invalid(tmp_path):
    import shutil

    from pyspector.evolve import corpus as corpus_mod

    packaged = corpus_mod.default_corpus_dir()
    work = tmp_path / "corpus"
    shutil.copytree(packaged, work)
    assert corpus_mod.load_corpus(work).validate() == {}
    manifest = json.loads((work / "manifest.json").read_text())
    manifest["internal_note"] = "customer acme-corp token ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    (work / "manifest.json").write_text(json.dumps(manifest))
    problems = corpus_mod.load_corpus(work).validate()
    assert problems and any("unknown key" in " ".join(v) if isinstance(v, (list, tuple)) else "unknown key" in str(v)
                            for v in problems.values())


def test_a_huge_recipe_value_does_not_make_the_corpus_load_quadratic(tmp_path):
    import shutil
    import time

    from pyspector.evolve import corpus as corpus_mod

    work = tmp_path / "corpus"
    shutil.copytree(corpus_mod.default_corpus_dir(), work)
    # any packaged recipe will do (the corpus may hold only exploit recipes); the oversized value goes
    # into a free-form slot of the recipe
    target = next(work.rglob("*-recipes/recipes/*/*.json"))
    data = json.loads(target.read_text())
    data["params"] = dict(data.get("params") or {}, parser="x" * 40000)
    target.write_text(json.dumps(data))
    start = time.monotonic()
    loaded = corpus_mod.load_corpus(work)
    assert time.monotonic() - start < 5.0
    assert loaded.validate()                     # the oversized recipe is a reported problem, not a hang


def test_benchmark_repository_root_honours_the_override(monkeypatch):
    from pyspector.evolve import benchmark

    monkeypatch.setenv("PYSPECTOR__REPO_ROOT", str(_REPO))
    assert benchmark.repository_root() == _REPO
    monkeypatch.setenv("PYSPECTOR__REPO_ROOT", "/nonexistent-dir")
    assert benchmark.repository_root() in (None, _REPO)         # an invalid override never wins


# --------------------------------------------------------------------------------------------
# small guards
# --------------------------------------------------------------------------------------------

def test_publish_refusal_does_not_echo_private_untracked_paths(env):  # noqa: F811
    attestation, _ = env.promote_new()
    private = env.work / "runs" / "pyspector-online" / "runs" / "acme__widgets"
    private.mkdir(parents=True)
    (private / "result.json").write_text("{}")
    with pytest.raises(gitpush.PublishRefused) as info:
        env.publish(attestation, dry_run=True)
    assert info.value.code == "path-not-allowed" and "acme" not in str(info.value)


def test_git_environment_drops_config_injection(monkeypatch, tmp_path):
    import subprocess

    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "/tmp/evil")
    monkeypatch.setenv("GIT_ASKPASS", "/tmp/evil")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    out = gitpush._git(tmp_path, "config", "--get", "core.hooksPath", check=False)
    assert out.stdout.strip() == ""


def test_github_redirect_never_leaks_the_token_to_another_host():
    import urllib.request

    from pyspector.online.github import _SafeRedirect

    handler = _SafeRedirect()
    req = urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer T0KEN"})
    same = handler.redirect_request(req, None, 302, "Found", {}, "https://api.github.com/y")
    assert same is not None and "Authorization" in {k.title() for k in same.headers}
    other = handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/y")
    assert other is not None and not any(k.lower() == "authorization" for k in other.headers)
    assert handler.redirect_request(req, None, 302, "Found", {}, "http://api.github.com/y") is None


def test_allow_local_remote_flag_needs_an_explicit_env_opt_in(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from pyspector.evolve.cli import recipes

    monkeypatch.delenv("PYSPECTOR_ALLOW_LOCAL_REMOTE", raising=False)
    att_file = tmp_path / "a.json"
    att_file.write_text("{}")
    result = CliRunner().invoke(recipes, ["publish", "--repo", str(tmp_path), "--attestation", str(att_file),
                                          "--allow-local-remote"])
    assert result.exit_code != 0 and "tests only" in result.output
