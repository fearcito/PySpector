"""Lifecycle driver: staging isolation, attested promotion, calculated maturity, stable gates, quarantine."""
import copy
import hashlib
import json
import os
import stat

import pytest

from pyspector.evolve import anonymize, corpus as corpus_mod, governance, privacy, schema
from pyspector.evolve import attestation as att
from pyspector.evolve import peer_review as pr
from pyspector.evolve import promote
from pyspector.evolve.canonical import canonical_sha256, with_id
from pyspector.evolve.peer_review import FixtureSpec, ReviewEvidence
from pyspector.evolve.stats import OutcomeEvent
from test_evolve_anonymize import by_kind, run_evidence
from test_evolve_samples import exploit_recipe, fix_recipe, mutate

CHECKS = [(name, True, "ok") for name in att.MANDATORY_CHECKS]


@pytest.fixture(autouse=True)
def no_ambient_key(monkeypatch):
    monkeypatch.delenv(att.KEY_ENV, raising=False)
    monkeypatch.delenv(att.KEY_FILE_ENV, raising=False)


@pytest.fixture()
def live(tmp_path):
    root = tmp_path / "corpus"
    corpus_mod.write_manifest(root)
    return root


def tree_digest(root):
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def three_runs():
    return [run_evidence(tag="1", repo="o/a", shape="shape-1"), run_evidence(tag="2", repo="o/b", shape="shape-2"),
            run_evidence(tag="3", repo="o/c", shape="shape-3", partition="holdout")]


def review_evidence(candidates, *, events=True, pos=1, neg=1):
    fixtures = {}
    for c in candidates:
        sha = canonical_sha256(c.recipe)
        out = {"exploit": "verified", "fix": "proven", "detection": "detected"}[c.kind]
        fixtures[c.id] = ([FixtureSpec("p%d" % i, "positive", "recorded", {"recipe_sha256": sha, "outcome": out}) for i in range(pos)]
                          + [FixtureSpec("n%d" % i, "negative", "recorded", {"recipe_sha256": sha, "outcome": "not-reproduced"})
                             for i in range(neg)])
    evs = [e for c in candidates for e in c.events] if events else []
    return ReviewEvidence(events=evs, fixtures=fixtures)


def candidates():
    return anonymize.anonymize_runs(three_runs()).candidates


def stage_review(live, staging, cands, **kw):
    staged = promote.stage_candidates(live, cands, staging)
    evidence = review_evidence(cands, **kw)
    report = pr.review(staged, evidence, existing=promote.live_recipes(live), base_manifest_sha256=staged.base_manifest_sha256)
    return staged, evidence, report


# --------------------------------------------------------------------------------------------
# staging
# --------------------------------------------------------------------------------------------

def test_staging_never_touches_the_live_corpus_and_keeps_provenance_private(live, tmp_path):
    cands = candidates()
    before = tree_digest(live)
    staged = promote.stage_candidates(live, cands, tmp_path / "stage")
    assert tree_digest(live) == before
    assert staged.ids == sorted(c.id for c in cands) and staged.rejected == []
    assert staged.base_manifest_sha256 == promote.corpus_manifest_digest(live)
    files = sorted(p.relative_to(staged.staging_dir).as_posix() for p in staged.staging_dir.rglob("*.json"))
    assert "private/provenance.json" in files and "staged.json" in files
    prov = staged.staging_dir / "private" / "provenance.json"
    assert stat.S_IMODE(prov.stat().st_mode) == 0o600
    recipe_blob = "".join(p.read_text() for p in (staged.staging_dir / "recipes").rglob("*.json"))
    assert "o/a" not in recipe_blob and "shape-1" not in recipe_blob
    private = json.loads(prov.read_text())
    assert set(private) == set(staged.ids) and private[cands[0].id]["derived_from"] == ["o/a", "o/b", "o/c"]
    loaded = promote.StagedSet.load(staged.staging_dir)
    assert loaded.recipes == staged.recipes and loaded.base_manifest_sha256 == staged.base_manifest_sha256


def test_staging_directory_must_be_outside_the_corpus_and_empty(live, tmp_path):
    with pytest.raises(promote.PromotionError):
        promote.stage_candidates(live, candidates(), live / "stage")
    with pytest.raises(promote.PromotionError):
        promote.stage_candidates(live, candidates(), live)
    nonempty = tmp_path / "busy"
    nonempty.mkdir()
    (nonempty / "x").write_text("x")
    with pytest.raises(promote.PromotionError):
        promote.stage_candidates(live, candidates(), nonempty)


def test_staging_rejects_invalid_private_duplicate_and_quarantined(live, tmp_path):
    good = exploit_recipe()
    bad_schema = dict(good, operators=["nope"])
    leaky = mutate(good, preconditions=["route-resolved"], applicability=dict(good["applicability"], sink_family="x-canary-aaaaaaaaaaaaaaaaaaaa"))
    leaky["SENTINELkey"] = 1
    quarantined = with_id({**exploit_recipe(operators=["use-native-route", "move-entry-to-body", "select-oracle-family"])})
    quarantined = dict(quarantined, maturity="quarantined", quarantine={"reasons": ["manual"], "events": 0})
    corpus_mod.save_recipe(live, quarantined)
    staged = promote.stage_candidates(live, [good, good, bad_schema, leaky, quarantined, {"not": "a recipe"}], tmp_path / "s")
    reasons = sorted(r["reason"] for r in staged.rejected)
    assert staged.ids == [good["id"]]
    assert reasons.count("schema-invalid") == 3 and "duplicate" in reasons and "quarantined-in-corpus" in reasons


# --------------------------------------------------------------------------------------------
# promotion flow
# --------------------------------------------------------------------------------------------

def test_full_flow_candidate_then_stable(live, tmp_path):
    cands = candidates()
    assert {c.kind for c in cands} == {"exploit", "fix"}
    staged, evidence, report = stage_review(live, tmp_path / "s1", cands)
    assert report.approved, [f.to_dict() for f in report.blocking]
    result = promote.promote(staged, report.attestation, live, evidence)
    assert {w["maturity"] for w in result.written} == {"candidate"}         # one level at a time
    assert all(w["action"] == "promote" for w in result.written)
    corpus = corpus_mod.load_corpus(live)
    assert corpus.validate() == {}
    assert all(corpus.get(c.kind, c.id).effective_maturity == "candidate" for c in cands)
    assert result.new_manifest_sha256 == promote.corpus_manifest_digest(live) != result.base_manifest_sha256
    for recipe in promote.live_recipes(live):
        assert recipe["gates"]["peer_reviewed"] is True and recipe["gates"]["review_sha256"] == canonical_sha256(recipe)
        assert recipe["stats"].get("oracle_verified", 0) + recipe["stats"].get("fix_proven", 0) == 3

    # second cycle with the same evidence reaches stable (3 shapes, a holdout pass, no regression)
    staged2, evidence2, report2 = stage_review(live, tmp_path / "s2", cands)
    assert report2.approved
    result2 = promote.promote(staged2, report2.attestation, live, evidence2, regression_check=lambda recipes, c: [])
    assert {w["maturity"] for w in result2.written} == {"stable"}
    corpus = corpus_mod.load_corpus(live)
    assert corpus.validate() == {}
    assert all(corpus.get(c.kind, c.id).effective_maturity == "stable" for c in cands)


def test_one_shape_stays_candidate_even_with_a_forged_stable_claim(live, tmp_path):
    cands = anonymize.anonymize_runs([run_evidence(tag="1", repo="o/a", shape="shape-1")]).candidates
    staged = promote.stage_candidates(live, cands, tmp_path / "s")
    ev = review_evidence(cands)
    # a hostile staging directory whose recipes *claim* stable, with a hand-made approving attestation
    forged = [dict(c.recipe, maturity="stable") for c in cands]
    staged.recipes = forged
    attestation = att.create_attestation(forged, CHECKS, "approve", base_manifest_sha256=staged.base_manifest_sha256,
                                         fixtures={c.id: (1, 1) for c in cands})
    result = promote.promote(staged, attestation, live, ev)
    maturities = {w["maturity"] for w in result.written}
    assert maturities <= {"candidate", "guidance"} and "stable" not in maturities
    assert all(corpus_mod.load_corpus(live).get(w["kind"], w["id"]).effective_maturity != "stable" for w in result.written)


def test_maturity_never_exceeds_evidence_without_fixtures_or_events(live, tmp_path):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s", cands)
    bare = ReviewEvidence()
    attestation = att.create_attestation(staged.recipes, CHECKS, "approve", base_manifest_sha256=staged.base_manifest_sha256)
    result = promote.promote(staged, attestation, live, bare)       # no fixtures counted, no events: nothing is executable
    assert {w["maturity"] for w in result.written} == {"guidance"}
    corpus = corpus_mod.load_corpus(live)
    assert all(r.effective_maturity == "guidance" for r in corpus.all())


def test_refuses_without_valid_attestation_and_writes_nothing(live, tmp_path):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s", cands)
    before = tree_digest(live)

    def refused(attestation, **kw):
        with pytest.raises(promote.PromotionRefused) as info:
            promote.promote(staged, attestation, live, evidence, **kw)
        assert tree_digest(live) == before
        return info.value.reasons

    assert "attestation-missing" in refused(None)
    good = report.attestation
    rej = att.create_attestation(staged.recipes, [(n, False, "") for n in att.MANDATORY_CHECKS], "reject")
    assert "attestation-not-approved" in refused(rej)
    tampered = copy.deepcopy(good)
    tampered["artifact_sha256"] = "0" * 64
    assert "artifact-sha-mismatch" in refused(tampered)
    other = att.create_attestation(staged.recipes[:1], CHECKS, "approve", base_manifest_sha256=staged.base_manifest_sha256)
    assert "recipe-set-mismatch" in refused(other)
    stale = att.create_attestation(staged.recipes, CHECKS, "approve", base_manifest_sha256="a" * 64)
    assert "stale-base-manifest" in refused(stale)
    demotion = att.create_attestation(staged.recipes, CHECKS, "approve", kind="demotion",
                                      base_manifest_sha256=staged.base_manifest_sha256)
    assert "attestation-kind" in refused(demotion)
    with pytest.raises(att.AttestationError):
        promote.promote(staged, tmp_path / "missing.json", live, evidence)
    assert tree_digest(live) == before


def test_recipe_edited_after_review_is_refused(live, tmp_path):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s", cands)
    staged.recipes[0] = mutate(staged.recipes[0], negative_constraints=["authentication-required", "route-unresolved"]) \
        if staged.recipes[0]["kind"] == "exploit" else mutate(staged.recipes[0], negative_constraints=["argument-is-sanitized"])
    before = tree_digest(live)
    with pytest.raises(promote.PromotionRefused) as info:
        promote.promote(staged, report.attestation, live, evidence)
    assert "artifact-sha-mismatch" in info.value.reasons and tree_digest(live) == before


def test_stale_manifest_after_another_promotion_is_refused(live, tmp_path):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s", cands)
    corpus_mod.save_recipe(live, exploit_recipe(operators=["use-native-route", "move-entry-to-body", "select-oracle-family"]))
    with pytest.raises(promote.PromotionRefused) as info:
        promote.promote(staged, report.attestation, live, evidence)
    assert info.value.reasons == ["stale-base-manifest"]


def test_signature_is_enforced_when_a_key_is_configured(live, tmp_path, monkeypatch):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s", cands)
    monkeypatch.setenv(att.KEY_ENV, "promotion-key")
    with pytest.raises(promote.PromotionRefused) as info:
        promote.promote(staged, report.attestation, live, evidence)           # review ran without the key: unsigned
    assert info.value.reasons == ["signature-missing"]
    signed = att.create_attestation(staged.recipes, CHECKS, "approve", base_manifest_sha256=staged.base_manifest_sha256,
                                    fixtures={c.id: (1, 1) for c in cands})
    assert promote.promote(staged, signed, live, evidence).written


def test_revalidation_catches_schema_and_privacy_problems(live, tmp_path):
    good = exploit_recipe()
    staged = promote.stage_candidates(live, [good], tmp_path / "s")
    bad = copy.deepcopy(good)
    bad["negative_constraints"] = ["SENTINELconstraint"]
    bad = with_id(bad)
    staged.recipes = [bad]
    attestation = att.create_attestation([bad], CHECKS, "approve", base_manifest_sha256=staged.base_manifest_sha256)
    before = tree_digest(live)
    with pytest.raises(promote.PromotionRefused) as info:
        promote.promote(staged, attestation, live, None)
    assert any(r.startswith("schema-invalid") for r in info.value.reasons) and tree_digest(live) == before
    leaky = with_id(dict(good, preconditions=["route-resolved"], applicability=dict(good["applicability"], sink_family="homegrown-runner")))
    leaky["gates"] = {"peer_reviewed": False, "review_sha256": "z" * 64}
    staged.recipes = [leaky]
    att2 = att.create_attestation([leaky], CHECKS, "approve", base_manifest_sha256=staged.base_manifest_sha256)
    with pytest.raises(promote.PromotionRefused):
        promote.promote(staged, att2, live, None)


def test_batch_is_all_or_nothing(live, tmp_path, monkeypatch):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s", cands)
    before = tree_digest(live)
    real = corpus_mod.save_recipe
    calls = {"n": 0}

    def flaky(directory, recipe, **kw):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk full")
        return real(directory, recipe, **kw)

    monkeypatch.setattr(corpus_mod, "save_recipe", flaky)
    with pytest.raises(OSError):
        promote.promote(staged, report.attestation, live, evidence)
    assert calls["n"] == 2 and tree_digest(live) == before


# --------------------------------------------------------------------------------------------
# stable gates and the regression hook
# --------------------------------------------------------------------------------------------

def make_candidate_state(live, tmp_path, cands):
    staged, evidence, report = stage_review(live, tmp_path / "s1", cands)
    promote.promote(staged, report.attestation, live, evidence)


def test_regression_hook_runs_only_when_stable_is_in_reach_and_blocks_it(live, tmp_path):
    cands = candidates()
    calls = []
    staged, evidence, report = stage_review(live, tmp_path / "s1", cands)
    promote.promote(staged, report.attestation, live, evidence, regression_check=lambda r, c: calls.append(1) or [])
    assert calls == []                                                       # guidance -> candidate: no stable in reach
    staged2, evidence2, report2 = stage_review(live, tmp_path / "s2", cands)
    seen = {}

    def hook(recipes, corpus):
        seen["ids"] = sorted(r["id"] for r in recipes)
        seen["corpus"] = type(corpus).__name__
        return ["f" * 16]                                                   # an existing stable recipe regressed

    result = promote.promote(staged2, report2.attestation, live, evidence2, regression_check=hook)
    assert seen == {"ids": staged2.ids, "corpus": "Corpus"}
    assert {w["maturity"] for w in result.written} == {"quarantined"}        # a regression quarantines the newcomer
    assert result.evaluation.stable_regressions == ["f" * 16]
    assert all(r.effective_maturity == "quarantined" for r in corpus_mod.load_corpus(live).all())


def test_failing_regression_hook_refuses_promotion(live, tmp_path):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s1", cands)
    promote.promote(staged, report.attestation, live, evidence)
    staged2, evidence2, report2 = stage_review(live, tmp_path / "s2", cands)
    before = tree_digest(live)

    def boom(recipes, corpus):
        raise RuntimeError("suite crashed")

    with pytest.raises(promote.PromotionRefused) as info:
        promote.promote(staged2, report2.attestation, live, evidence2, regression_check=boom)
    assert info.value.reasons == ["regression-check-failed:RuntimeError"] and tree_digest(live) == before


def test_stable_needs_two_independent_shapes_and_a_holdout(live, tmp_path):
    runs = [run_evidence(tag="1", repo="o/a", shape="shape-1"), run_evidence(tag="2", repo="o/b", shape="shape-1")]
    cands = anonymize.anonymize_runs(runs).candidates              # same shape twice, no holdout
    staged, evidence, report = stage_review(live, tmp_path / "s1", cands)
    promote.promote(staged, report.attestation, live, evidence)
    staged2, evidence2, report2 = stage_review(live, tmp_path / "s2", cands)
    result = promote.promote(staged2, report2.attestation, live, evidence2)
    assert {w["maturity"] for w in result.written} == {"candidate"}
    decision = result.evaluation.decisions[staged2.ids[0]]
    assert governance.R_SHAPES in decision.reasons and governance.R_HOLDOUT in decision.reasons


# --------------------------------------------------------------------------------------------
# quarantine / demotion
# --------------------------------------------------------------------------------------------

def test_quarantine_is_sticky_and_released_only_by_explicit_evidence(live, tmp_path):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s1", cands)
    promote.promote(staged, report.attestation, live, evidence)
    victim = cands[0]
    q = promote.quarantine(victim.id, "false-match-observed", live, events=4)
    assert q.recipe["maturity"] == "quarantined" and q.recipe["quarantine"]["reasons"] == ["false-match-observed"]
    assert corpus_mod.load_corpus(live).get(victim.kind, victim.id).effective_maturity == "quarantined"
    assert corpus_mod.load_corpus(live).validate() == {}
    assert att.verify_attestation(q.attestation, [q.recipe], kind="demotion").ok
    # a re-staged identical recipe is refused at staging
    again = promote.stage_candidates(live, [victim], tmp_path / "s2")
    assert again.rejected == [{"id": victim.id, "reason": "quarantined-in-corpus"}] and again.recipes == []
    # even a hand-built stage with approving attestation and perfect evidence does not unquarantine it
    forced = promote.StagedSet(tmp_path / "forced", [victim.recipe],
                               base_manifest_sha256=promote.corpus_manifest_digest(live))
    attestation = att.create_attestation([victim.recipe], CHECKS, "approve",
                                         base_manifest_sha256=forced.base_manifest_sha256, fixtures={victim.id: (1, 1)})
    res = promote.promote(forced, attestation, live, review_evidence([victim]))
    assert res.written[0]["maturity"] == "quarantined" and res.written[0]["action"] == "hold"
    # explicit release with fresh evidence returns it to guidance, never straight to stable
    ev = review_evidence([victim])
    ev.release_quarantine = {victim.id}
    attestation2 = att.create_attestation([victim.recipe], CHECKS, "approve",
                                          base_manifest_sha256=promote.corpus_manifest_digest(live), fixtures={victim.id: (1, 1)})
    forced.base_manifest_sha256 = promote.corpus_manifest_digest(live)
    res2 = promote.promote(forced, attestation2, live, ev)
    assert res2.written[0]["maturity"] == "guidance" and res2.written[0]["action"] == "release"


def test_quarantine_and_demote_validation(live, tmp_path):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s1", cands)
    promote.promote(staged, report.attestation, live, evidence)
    rid = cands[0].id
    with pytest.raises(ValueError):
        promote.quarantine(rid, "Not A Token", live)
    with pytest.raises(promote.PromotionError):
        promote.quarantine("0" * 16, "manual", live)
    with pytest.raises(promote.PromotionError):
        promote.demote(rid, live, "candidate")                              # already candidate: must lower
    d = promote.demote(rid, live, "guidance", reason="manual-demotion")
    assert d.recipe["maturity"] == "guidance" and att.verify_attestation(d.attestation, [d.recipe], kind="demotion").ok
    with pytest.raises(ValueError):
        promote.demote(rid, live, "stable")
    q = promote.quarantine(rid, "second-reason", live)
    q2 = promote.quarantine(rid, "third-reason", live)
    assert q2.recipe["quarantine"]["reasons"] == ["second-reason", "third-reason"]


def test_corpus_version_survives_promotion_and_quarantine(live, tmp_path):
    manifest = json.loads((live / "manifest.json").read_text())
    manifest["corpus_version"] = "1.2.3"
    (live / "manifest.json").write_text(json.dumps(manifest))
    assert promote.read_corpus_version(live) == "1.2.3"
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s1", cands)
    promote.promote(staged, report.attestation, live, evidence)
    assert promote.read_corpus_version(live) == "1.2.3"
    promote.quarantine(cands[0].id, "manual", live)
    assert promote.read_corpus_version(live) == "1.2.3"
    assert corpus_mod.load_corpus(live).validate() == {}


def test_evaluate_without_attestation_leaves_review_gate_unmet(live, tmp_path):
    cands = candidates()
    staged, evidence, report = stage_review(live, tmp_path / "s", cands)
    ev = promote.evaluate(staged, evidence)
    assert not ev.attestation_ok
    assert all(d.to_maturity == "guidance" and governance.R_REVIEW in d.reasons for d in ev.decisions.values())
    ev2 = promote.evaluate(staged, evidence, attestation=report.attestation, corpus_dir=live)
    assert ev2.attestation_ok and {d.to_maturity for d in ev2.decisions.values()} == {"candidate"}
    tampered = copy.deepcopy(report.attestation)
    tampered["checks"][0]["passed"] = False
    ev3 = promote.evaluate(staged, evidence, attestation=tampered, corpus_dir=live)
    assert not ev3.attestation_ok and ev3.attestation_reasons
