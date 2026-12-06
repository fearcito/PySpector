"""End-to-end ``pyspector online`` on LOCAL repositories: clone -> scan -> verify -> fix -> private evidence -> resume
-> learn (anonymise, stage, review, promote) -> preflight / estimate.

A vulnerable Flask app (the ``cmd_basic`` fixture, ``ping`` swapped for ``echo``) is committed into a local git
repository and cloned (``--local-only``: no network, no GitHub, no push) by the real command in the local sandbox
(``PYSPECTOR_DISPOSABLE=1``).  Learning goes into a COPY of the packaged corpus layout (without the seeded recipes) in a temp dir; the packaged corpus is
asserted untouched.  Loopback only; everything under temp directories.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List

import jsonschema
import pytest
from click.testing import CliRunner

from pyspector.cli import cli
from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import privacy
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.online.estimate import estimate, load_history

REPO = Path(__file__).resolve().parent.parent.parent
FIXTURE = REPO / "tests" / "fixtures" / "apps" / "flask" / "cmd_basic"
REPORT_SCHEMA = json.loads((REPO / "src" / "pyspector" / "schemas" / "report-v2.schema.json").read_text(encoding="utf-8"))
GIT_ID = ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"]
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is required")


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(cwd), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def make_bare_repo(base: Path, name: str, *, orm: bool = False) -> Path:
    """A local bare repository holding the vulnerable fixture (``orm`` adds an ORM dependency: another shape)."""
    work = base / ("work-" + name)
    shutil.copytree(FIXTURE, work, ignore=shutil.ignore_patterns("__pycache__"))
    app = work / "app.py"
    app.write_text(app.read_text(encoding="utf-8").replace('"ping -c 1 " +', '"echo " +'), encoding="utf-8")
    requirements = work / "requirements.txt"
    text = requirements.read_text(encoding="utf-8") if requirements.exists() else "flask>=2.0\n"
    requirements.write_text(text + ("sqlalchemy>=2.0\n" if orm else ""), encoding="utf-8")
    git(work, "init", "-q", "-b", "main")
    git(work, "add", ".")
    git(work, *GIT_ID, "commit", "-q", "-m", "initial")
    bare = base / (name + ".git")
    subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE)
    return bare


def tree_digest(root: Path) -> Dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


def online(*args: Any):
    return CliRunner().invoke(cli, ["online", *[str(a) for a in args]])


def repo_dirs(state: Path) -> List[Path]:
    return sorted(p for p in (state / "runs").iterdir() if p.is_dir())


def recipe_documents(corpus: Path) -> List[Dict[str, Any]]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(corpus.rglob("*.json")) if p.name != "manifest.json"]


# --------------------------------------------------------------------------------------------
# the passes (run once; the tests below assert different parts)
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def env():
    mp = pytest.MonkeyPatch()
    mp.setenv("PYSPECTOR_DISPOSABLE", "1")
    mp.setenv("PYSPECTOR_VERIFY_INSTALL_DEPS", "0")          # this interpreter's Flask: no network, no venv build
    mp.setenv("PYSPECTOR_VERIFY_ORACLE_WAIT", "1.5")
    mp.delenv("GITHUB_TOKEN", raising=False)
    mp.delenv("GH_TOKEN", raising=False)
    yield
    mp.undo()


@pytest.fixture(scope="module")
def world(env, tmp_path_factory):
    # NOT tmp_path: a ``test_*`` directory name is excluded by the scanner's default patterns
    base = tmp_path_factory.mktemp("onl")
    bare = make_bare_repo(base, "cmdrepo")
    bare_orm = make_bare_repo(base, "ormrepo", orm=True)
    repos = base / "repos.txt"
    repos.write_text("# local repositories\n%s\n" % bare)
    both = base / "repos-both.txt"
    both.write_text("%s\n%s\n" % (bare, bare_orm))
    corpus_copy = base / "corpus"
    # the packaged corpus is seeded (docs/online/EVOLUTION.md): learning starts from its layout WITHOUT the seeded
    # recipes, because these tests count exactly what the run itself derives and promotes
    shutil.copytree(corpus_mod.packaged_corpus_dir(), corpus_copy, ignore=shutil.ignore_patterns("*-recipes"))
    corpus_mod.write_manifest(corpus_copy)
    return {"base": base, "bare": bare, "bare_orm": bare_orm, "repos": repos, "both": both, "corpus": corpus_copy,
            "packaged_before": tree_digest(corpus_mod.packaged_corpus_dir())}


@pytest.fixture(scope="module")
def plain_pass(world):
    """Pass 1 (no evolution) and pass 2 (resume)."""
    state = world["base"] / "state-plain"
    args = ["--repos", world["repos"], "--local-only", "--runtime", "local", "--state-dir", state, "--no-evolve",
            "--json", "--skip-preflight"]
    first = online(*args)
    second = online(*args)
    return {"state": state, "first": first, "second": second,
            "first_doc": json.loads(first.stdout), "second_doc": json.loads(second.stdout)}


@pytest.fixture(scope="module")
def learn_pass(world):
    """Pass 3 (evolution into a corpus COPY, one observation) and pass 4 (a second repository of another shape)."""
    state = world["base"] / "state-learn"
    common = ["--local-only", "--runtime", "local", "--state-dir", state, "--corpus", world["corpus"], "--json",
              "--skip-preflight"]
    one = online("--repos", world["repos"], *common)
    one_docs = recipe_documents(world["corpus"])
    two = online("--repos", world["both"], *common)
    return {"state": state, "one": one, "one_doc": json.loads(one.stdout), "one_recipes": one_docs, "two": two,
            "two_doc": json.loads(two.stdout), "two_recipes": recipe_documents(world["corpus"])}


# --------------------------------------------------------------------------------------------
# pass 1: verify + fix, private evidence, summary
# --------------------------------------------------------------------------------------------

def test_the_local_repository_is_processed_verified_and_fixed(plain_pass):
    first, doc = plain_pass["first"], plain_pass["first_doc"]
    assert first.exit_code == 0, first.output + first.stderr
    assert doc["status"] == "finished" and doc["resumed"] is False
    m = doc["metrics"]
    assert (m["repos_processed"], m["repos_failed"], m["verified"], m["fixes_proven"]) == (1, 0, 1, 1)
    assert m["findings"] >= 1 and m["causal"] == 1 and m["inconclusive"] == 0 and m["startup_failures"] == 0
    assert m["verified_per_hour"] > 0 and m["proven_fixes_per_hour"] > 0
    assert m["time_to_proof_p50_s"] is not None and m["time_to_fix_p50_s"] >= m["time_to_proof_p50_s"]
    assert m["docker_minutes"] == 0.0                                   # the local runtime used no Docker
    assert doc["queue"]["done"] == 1 and doc["queue"]["remaining"] == 0
    assert doc["evolution"]["enabled"] is False and doc["evolution"]["reason"] == "--no-evolve"
    assert doc["repos"][0]["outcome"] == "done" and doc["repos"][0]["verified"] == 1 and doc["repos"][0]["fixed"] == 1


def test_private_evidence_holds_the_proof_and_the_proven_fix(plain_pass):
    state = plain_pass["state"]
    [repo_dir] = repo_dirs(state)
    assert re.match(r"^local__cmdrepo", repo_dir.name)
    report = json.loads((repo_dir / "report.json").read_text(encoding="utf-8"))
    errors = ["/".join(str(p) for p in e.absolute_path) + ": " + e.message
              for e in jsonschema.Draft202012Validator(REPORT_SCHEMA).iter_errors(report)]
    assert errors == [] and report["schema_version"] == 2
    issue = [i for i in report["issues"] if i["rule_id"] == "PY103"][0]
    assert issue["exploitation"]["outcome"] == "verified" and issue["exploitation"]["runtime"] == "local"
    assert issue["exploitation"]["evidence"]["sink"]["matched_planned_sink"] is True
    assert any(c["kind"] == "negative" and c["passed"] for c in issue["exploitation"]["controls"])
    fix = issue["fix"]
    assert fix["outcome"] == "proven" and fix["diff"]
    assert [s["name"] for s in fix["validation"]["steps"] if s["passed"]] == list(PROOF_SANDWICH_STEPS)
    result = json.loads((repo_dir / "result.json").read_text(encoding="utf-8"))
    assert result["outcome"] == "done" and result["verified"] == 1 and result["fixes_proven"] == 1
    assert result["framework"] == "flask" and len(result["revision"]) == 40 and result["result_path"].endswith("report.json")
    assert result["timings"]["clone_s"] >= 0 and result["timings"]["verify_s"] > 0
    assert not (repo_dir / "checkout").exists() and not (repo_dir / "work").exists()
    # private data lives only below runs/<owner>__<repo>/ (plus the shared state files)
    top = {p.name for p in state.iterdir()}
    assert top == {"events.jsonl", "online.lock", "queue.sqlite", "runs", "state.json", "summary.json"}, top
    assert not (state / "staging").exists() and not (state / "evolve").exists()
    blob = (state / "events.jsonl").read_text() + (state / "summary.json").read_text() + (state / "state.json").read_text()
    assert "/ping" not in blob and "pys" not in re.sub(r"pyspector", "", blob)      # no route, no canary in shared files


def test_events_have_the_shape_the_estimator_reads(plain_pass):
    state = plain_pass["state"]
    events = [json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()]
    names = [e["event"] for e in events]
    assert names.count("run.start") == 2 and names.count("run.end") == 2 and names.count("repo.start") == 1
    end = [e for e in events if e["event"] == "repo.end"][0]
    assert end["outcome"] == "done" and end["duration_s"] > 0 and end["verified"] == 1 and end["fixed"] == 1
    assert end["docker_s"] == 0.0 and end["queue_status"] == "done"
    history = load_history(state / "events.jsonl")
    assert len(history) == 1
    est = estimate({"limit": 1, "concurrency": 1}, {"remaining": 1}, history)
    assert est.samples == 1 and est.source == "defaults"                       # < 3 samples: documented defaults


# --------------------------------------------------------------------------------------------
# pass 2: resume
# --------------------------------------------------------------------------------------------

def test_the_second_pass_skips_the_completed_repository(plain_pass):
    second = plain_pass["second"]
    assert second.exit_code == 0, second.output + second.stderr
    doc = plain_pass["second_doc"]
    assert doc["resumed"] is True and doc["status"] == "finished"
    assert doc["counts"]["already_known"] == 1 and doc["counts"]["enqueued"] == 0
    assert doc["metrics"]["repos_processed"] == 0 and doc["metrics"]["verified"] == 0 and doc["repos"] == []
    assert doc["queue"]["done"] == 1
    assert len(repo_dirs(plain_pass["state"])) == 1


# --------------------------------------------------------------------------------------------
# passes 3 + 4: learning (guidance first, candidate on a second shape), privacy, isolation
# --------------------------------------------------------------------------------------------

def test_one_observation_is_staged_and_promoted_as_guidance_only(world, learn_pass):
    one = learn_pass["one"]
    assert one.exit_code == 0, one.output + one.stderr
    doc = learn_pass["one_doc"]
    assert doc["evolution"]["enabled"] is True and doc["evolution"]["corpus"] == str(world["corpus"].resolve())
    assert doc["evolution"]["staged"] == 2 and doc["evolution"]["promoted"] == 2
    recipes = learn_pass["one_recipes"]
    assert sorted(r["kind"] for r in recipes) == ["exploit", "fix"]
    assert {r["maturity"] for r in recipes} == {"guidance"}                  # no executable maturity from one observation
    loaded = corpus_mod.load_corpus(world["corpus"])
    assert loaded.validate() == {} and loaded.select("exploit") == [] and loaded.select("fix") == []
    [repo_dir] = repo_dirs(learn_pass["state"])[:1]
    evolution = json.loads((repo_dir / "result.json").read_text())["evolution"]
    assert evolution["tier"] == "guidance" and evolution["blocking"] == ["fixtures-missing"]
    staging = sorted((learn_pass["state"] / "staging").iterdir())
    assert staging and (staging[0] / "attestation.json").exists() and (staging[0] / "private" / "provenance.json").exists()


def test_a_second_independent_shape_earns_candidate_never_stable(world, learn_pass):
    two = learn_pass["two"]
    assert two.exit_code == 0, two.output + two.stderr
    doc = learn_pass["two_doc"]
    assert doc["counts"]["already_known"] == 1 and doc["counts"]["enqueued"] == 1
    assert doc["metrics"]["repos_processed"] == 1 and doc["metrics"]["verified"] == 1
    recipes = learn_pass["two_recipes"]
    assert sorted(r["kind"] for r in recipes) == ["exploit", "fix"]            # same anonymous recipes: ids are content hashes
    assert {r["maturity"] for r in recipes} == {"candidate"}
    for r in recipes:
        assert r["gates"]["peer_reviewed"] is True and r["gates"]["positive_fixtures"] == 1
        assert r["evidence"]["independent_repositories"] == 2
    assert {r["id"] for r in recipes} == {r["id"] for r in learn_pass["one_recipes"]}
    assert corpus_mod.load_corpus(world["corpus"]).validate() == {}


def test_no_private_string_reaches_any_recipe(world, learn_pass):
    recipes = learn_pass["two_recipes"]
    blob = "".join(p.read_text(encoding="utf-8") for p in world["corpus"].rglob("*") if p.is_file())
    private = [str(world["base"]), world["base"].name, "cmdrepo", "ormrepo", "work-cmdrepo", "/ping", "app.py",
               "localhost", "echo ", "host=", "local/", "pyspector-local", "checkout"]
    for repo_dir in repo_dirs(learn_pass["state"]):
        result = json.loads((repo_dir / "result.json").read_text())
        private += [result["revision"], result["shape"]]
    canaries = set(re.findall(r"pys[0-9a-f]{16}", "".join(
        (d / "report.json").read_text() for d in repo_dirs(learn_pass["state"]))))
    assert canaries, "the evidence should contain this run's canaries"
    for secret in private + sorted(canaries):
        if secret:
            assert secret.lower() not in blob.lower(), "private string leaked into the corpus: %r" % secret
    for recipe in recipes:
        assert privacy.lint_recipe(recipe, private_terms=[t for t in private if len(t) >= 4] + sorted(canaries)) == []
    # recipes name no repository, path, route or payload by construction: only vocabulary tokens
    assert all(r["applicability"]["framework"] == "flask" for r in recipes)


def test_nothing_outside_the_corpus_copy_and_the_state_directory_changed(world, learn_pass):
    assert tree_digest(corpus_mod.packaged_corpus_dir()) == world["packaged_before"]
    top = sorted(p.name for p in world["base"].iterdir())
    assert top == sorted(["work-cmdrepo", "work-ormrepo", "cmdrepo.git", "ormrepo.git", "repos.txt", "repos-both.txt",
                          "corpus", "state-plain", "state-learn"]), top
    # the source repositories are untouched (their working copies are clean, their bare repos unchanged)
    for name in ("work-cmdrepo", "work-ormrepo"):
        status = subprocess.run(["git", "status", "--porcelain"], cwd=str(world["base"] / name), stdout=subprocess.PIPE,
                                universal_newlines=True).stdout
        assert status.strip() == ""
    assert {p.name for p in learn_pass["state"].iterdir()} == {
        "events.jsonl", "online.lock", "queue.sqlite", "runs", "state.json", "summary.json", "staging", "evolve"}
    assert not list(world["base"].glob("**/.git/hooks/*pyspector*"))


# --------------------------------------------------------------------------------------------
# preflight / estimate through the real command
# --------------------------------------------------------------------------------------------

def test_preflight_prints_the_checks_and_its_exit_code_matches(world, plain_pass):
    result = online("--preflight", "--local-only", "--runtime", "local", "--state-dir", plain_pass["state"])
    assert "preflight:" in result.output and "[ ok ] git" in result.output and "isolation" in result.output
    assert "github-token" in result.output and "network" not in result.output       # local-only: no network probe
    ready = "preflight: READY" in result.output
    assert ready == (result.exit_code == 0)
    as_json = online("--preflight", "--local-only", "--runtime", "local", "--json", "--state-dir", plain_pass["state"])
    doc = json.loads(as_json.stdout)
    assert doc["ok"] == (as_json.exit_code == 0) and {c["name"] for c in doc["checks"]} >= {"git", "isolation", "lock"}
    # preflight is read-only
    assert {p.name for p in plain_pass["state"].iterdir()} == {
        "events.jsonl", "online.lock", "queue.sqlite", "runs", "state.json", "summary.json"}


def test_estimate_reads_the_queue_and_history(world, plain_pass):
    result = online("--estimate", "--local-only", "--repos", world["repos"], "--state-dir", plain_pass["state"])
    assert result.exit_code == 0, result.output
    assert "nothing left to run" in result.output and "repositories to process: 0" in result.output
    fresh = online("--estimate", "--local-only", "--repos", world["both"], "--state-dir", plain_pass["state"],
                   "--concurrency", 2, "--json")
    doc = json.loads(fresh.stdout)
    assert doc["estimate"]["repos"] == 1 and doc["estimate"]["concurrency"] == 2        # one of the two is already done
    assert doc["estimate"]["samples"] == 1 and doc["plan"]["concurrency"] == 2
