"""The seeding machinery (offline: the verification engine is not run): the exploration library, fix-parameter
variants, trial books, framework anti-unification, holdout events, the promotion rounds (every gate satisfied and
violated against the real governance), corpus writing and the command line."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from pyspector.evolve import anonymize, corpus as corpus_mod, governance, matching, operator_ids as ids, regressions
from pyspector.evolve import seed
from pyspector.evolve.benchmark import Benchmark, Expected, RepoSpec, build_benchmark
from pyspector.evolve.canonical import canonical_sha256, has_canonical_id, with_id
from pyspector.evolve.experiment import (
    EngineRecipeBook,
    ExperimentOptions,
    FindingRecord,
    RepoRun,
    RunContext,
    run_experiment,
)
from pyspector.evolve.stats import OutcomeEvent
from pyspector.verify.recipes_runtime import validate_operators

from test_evolve_samples import descriptor, exploit_recipe, fix_recipe

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "apps"


# --------------------------------------------------------------------------------------------
# exploration library, fix variants, books
# --------------------------------------------------------------------------------------------

def test_exploration_library_is_allowlisted_ordered_and_carries_no_recipe_id():
    hints = seed.exploration_hints()
    assert len(hints) == len(seed.EXPLORATION_OPERATORS)
    for hint in hints:
        assert validate_operators(hint.operators) == hint.operators          # raises on anything off the allowlist
        assert hint.maturity == "stable" and hint.recipe_id.startswith("explore-")
        assert not ids.is_exploit_operator(hint.recipe_id)
    assert [h.priority for h in hints] == sorted((h.priority for h in hints), reverse=True)
    assert hints[0].operators == ["encode-as-base64"]
    assert [h.operators for h in hints] == [list(o) for o in seed.EXPLORATION_OPERATORS]     # deterministic


def test_fix_variants_are_single_parameter_changes_of_enum_and_boolean_parameters():
    assert seed.fix_variants("shell-free-argument-execution") == [
        {"preserve_os_system_status": False}, {"reject_leading_dash": False}]
    ssrf = seed.fix_variants("ssrf-destination-policy")
    assert {"mode": "public-address"} in ssrf and {"mode": "allowlist"} in ssrf and {"redirects": "disable"} in ssrf
    assert {"mode": "auto"} not in ssrf and {"redirects": "validate"} not in ssrf         # never the default
    assert all(len(v) == 1 for v in ssrf)
    assert not any("allowed_hosts" in v or "schemes" in v for v in ssrf)               # lists are never explored
    attr = seed.fix_variants("dynamic-attribute-allowlist")
    assert {"policy": "public-names"} in attr and {"exclude_sensitive": False} in attr
    from pyspector.fix.registry import default_registry

    registry = default_registry()
    for op_id in registry.ids():
        for variant in seed.fix_variants(op_id):
            registry.validate_params(op_id, dict(variant))                                # every variant is valid
    assert seed.fix_variants("dynamic-attribute-allowlist") == attr                      # deterministic


def test_exploration_book_serves_copies_and_remembers_outcomes():
    from pyspector.evolve.corpus import FixCandidate

    book = seed.ExplorationBook(hints=seed.exploration_hints(), fixes=[FixCandidate("", "stable", "import-allowlist", {})])
    first = book.exploit_hints(descriptor())
    first[0].operators.append("tamper")
    assert "tamper" not in book.exploit_hints(descriptor())[0].operators
    assert book.fix_candidates(descriptor())[0].operator == "import-allowlist"
    book.record_outcome("outcome")
    assert book.outcomes == ["outcome"]


def test_trial_books_serve_staged_recipes_as_executable_even_when_they_are_only_guidance():
    recipe = exploit_recipe()
    assert recipe["maturity"] == "guidance"
    factory = seed.trial_book_factory([recipe])
    ctx = RunContext()
    book = factory(seed.CONFIGS["D"], ctx)
    hints = book.exploit_hints(descriptor(), "flask")
    assert [h.recipe_id for h in hints] == [recipe["id"]] and hints[0].maturity == "stable"
    # the same corpus, loaded the normal way, serves nothing: maturity is calculated, never claimed
    book_normal = corpus_mod.RecipeBook(corpus_mod.Corpus(Path("/nonexistent-corpus-for-test")))
    assert book_normal.exploit_hints(descriptor()) == []
    # kind selection and derivation exclusion still apply to trials
    only_fix = factory(seed.CONFIGS["C"], ctx)
    assert only_fix.exploit_hints(descriptor(), "flask") == []
    excluded = factory(seed.CONFIGS["D"], RunContext(exclude_recipes=(recipe["id"],)))
    assert excluded.exploit_hints(descriptor(), "flask") == []
    fixer = seed.trial_book_factory([fix_recipe()])(seed.CONFIGS["D"], ctx)
    assert [c.operator for c in fixer.fix_candidates(descriptor())] == ["shell-free-argument-execution"]


def proven_fix(diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = eval(v)\n+x = _safe_literal_eval(v)  # listed\n"):
    from pyspector.fix.models import PROOF_SANDWICH_STEPS, FixResult, ProofStep

    return FixResult(finding_id="pys1-0", outcome="proven", operator="safe-parse-instead-of-eval",
                     params={"parser": "literal"}, file="app.py", files=["app.py"], diff=diff,
                     steps=[ProofStep(n, True) for n in PROOF_SANDWICH_STEPS])


def test_the_diff_handed_to_the_anonymiser_is_neutral_but_the_proof_is_untouched():
    fix = proven_fix()
    neutral = seed._without_diff(fix)
    assert fix.proof_errors() == [] and neutral.proof_errors() == []                    # still a complete, proven fix
    assert "listed" not in neutral.diff and "eval" not in neutral.diff and neutral.diff.strip()
    assert (neutral.operator, neutral.params, neutral.outcome) == (fix.operator, fix.params, fix.outcome)
    assert "listed" in fix.diff                                                          # the original is not mutated
    assert seed._without_diff(proven_fix(diff="")).diff == ""                            # an absent diff stays absent


def test_declared_operator_parameter_tokens_become_anonymiser_vocabulary_and_nothing_else(monkeypatch):
    saved = anonymize._VOCAB_WORDS
    try:
        monkeypatch.setattr(anonymize, "_VOCAB_WORDS", frozenset(w for w in saved if w not in ("public", "parser")))
        recipe = {"schema_version": 2, "kind": "fix", "operator": "dynamic-attribute-allowlist",
                  "params": {"policy": "public-names"}, "applicability": {"class": "dynamic-attribute"}}
        assert anonymize.leaked_terms(recipe, ["public"]) == [0]                          # a leak before the extension
        added = seed.extend_anonymizer_vocabulary()
        assert added >= 2 and "public" in anonymize._VOCAB_WORDS and "parser" in anonymize._VOCAB_WORDS
        assert anonymize.leaked_terms(recipe, ["public"]) == []
        assert seed.extend_anonymizer_vocabulary() == 0                                   # idempotent
        recipe["params"] = {"policy": "public-names", "x": "fixture-handler-name"}
        assert anonymize.leaked_terms(recipe, ["fixture-handler-name"]) == [0]            # a real leak still is one
    finally:
        monkeypatch.undo()
        seed.extend_anonymizer_vocabulary()


# --------------------------------------------------------------------------------------------
# framework anti-unification
# --------------------------------------------------------------------------------------------

def candidate_for(recipe: Dict[str, Any], repository: str, shape: str, roles=None) -> anonymize.Candidate:
    event = OutcomeEvent(recipe_id=recipe["id"], kind=recipe["kind"], matched=True, attempted=True, sink_reached=True,
                         oracle_verified=True, repository=repository, repository_shape=shape, partition="train",
                         label="positive", applicability={k: str(v) for k, v in recipe["applicability"].items()},
                         run_id="r", finding_id="f-" + repository)
    return anonymize.Candidate(recipe=recipe, kind=recipe["kind"], observations=1, shape_counts={shape: 1},
                               derived_from=[repository], operator_roles=dict(roles or {}), events=[event])


def exploit_for(framework: str, operators=("encode-as-base64",), **over) -> Dict[str, Any]:
    recipe = exploit_recipe()
    recipe["operators"] = list(operators)
    recipe["applicability"] = dict(recipe["applicability"], framework=framework)
    recipe.update(over)
    return with_id({k: v for k, v in recipe.items() if k != "id"})


def test_framework_anti_unification_merges_content_seen_on_two_frameworks():
    flask, fastapi = exploit_for("flask"), exploit_for("fastapi")
    assert flask["id"] != fastapi["id"]
    out = seed.generalize_frameworks([candidate_for(flask, "r1", "s1", {"encode-as-base64": "enabled"}),
                                      candidate_for(fastapi, "r2", "s2", {"encode-as-base64": "enabled"})])
    assert len(out) == 1
    merged = out[0]
    assert "framework" not in merged.recipe["applicability"] and has_canonical_id(merged.recipe)
    assert merged.observations == 2 and sorted(merged.derived_from) == ["r1", "r2"]
    assert merged.shape_counts == {"s1": 1, "s2": 1}
    assert {e.recipe_id for e in merged.events} == {merged.id} and len(merged.events) == 2
    assert all("framework" not in (e.applicability or {}) for e in merged.events)
    assert merged.operator_roles == {"encode-as-base64": "enabled"}


def test_framework_anti_unification_keeps_single_framework_and_different_content_apart():
    flask = exploit_for("flask")
    one = seed.generalize_frameworks([candidate_for(flask, "r1", "s1")])
    assert [c.recipe["applicability"]["framework"] for c in one] == ["flask"] and one[0].id == flask["id"]
    other = exploit_for("fastapi", operators=("encode-as-json",))
    apart = seed.generalize_frameworks([candidate_for(flask, "r1", "s1"), candidate_for(other, "r2", "s2")])
    assert sorted(c.recipe["applicability"]["framework"] for c in apart) == ["fastapi", "flask"]
    two = [candidate_for(flask, "r1", "s1"), candidate_for(exploit_for("fastapi"), "r2", "s2")]
    assert len(seed.generalize_frameworks(two, min_frameworks=3)) == 2                  # evidence threshold
    assert len(seed.generalize_frameworks(two, min_frameworks=2)) == 1


def test_framework_anti_unification_works_for_fix_recipes_and_is_deterministic():
    def fix_for(framework):
        recipe = fix_recipe()
        recipe["applicability"] = dict(recipe["applicability"], framework=framework)
        recipe["params"] = {"reject_leading_dash": False}
        return with_id({k: v for k, v in recipe.items() if k != "id"})

    cands = [candidate_for(fix_for("flask"), "r1", "s1"), candidate_for(fix_for("django"), "r2", "s2")]
    first = seed.generalize_frameworks(cands)
    second = seed.generalize_frameworks(list(reversed(cands)))
    assert [c.id for c in first] == [c.id for c in second] and len(first) == 1
    assert first[0].recipe["params"] == {"reject_leading_dash": False}
    assert "framework" not in first[0].recipe["applicability"]


# --------------------------------------------------------------------------------------------
# holdout events (from a fake experiment)
# --------------------------------------------------------------------------------------------

RID_X = "1" * 16
RID_Y = "2" * 16


def make_bench() -> Benchmark:
    specs = [RepoSpec(id="flask-p%d" % i, fixture="flask/cmd_basic", framework="flask", family="command-injection",
                      shape="s%d" % (i % 2), label="positive", expected=Expected(1, 1, 1)) for i in range(12)]
    specs += [RepoSpec(id="flask-n%d" % i, fixture="flask/cmd_basic", framework="flask", family="command-injection",
                       shape="neg", label="negative", expected=Expected(0, 0, 0)) for i in range(6)]
    return build_benchmark(specs, seed="t-1", holdout_percent=50, fixtures_dir=FIXTURES)


def rec(fid, *, verified=False, proven=False, recipes=(), fix_recipe_=None, consulted=(), sink=None, **kw):
    r = FindingRecord(finding_id=fid, family="command-injection", classification="causal",
                      outcome="verified" if verified else "not-reproduced", attempts=1, verified=verified,
                      sink_hit=verified if sink is None else sink, fix_proven=proven, fix_materialized=proven,
                      fix_outcome="proven" if proven else None, exploit_recipes=list(recipes),
                      fix_recipe=fix_recipe_, consulted=list(consulted))
    for k, v in kw.items():
        setattr(r, k, v)
    return r


class Fake:
    def __init__(self, fn):
        self.fn = fn

    def run(self, spec, config, ctx):
        return RepoRun(spec.id, config.id, findings=self.fn(spec, config))


def experiment(bm, fn):
    return run_experiment(bm, Fake(fn), options=ExperimentOptions(configs=("A", "D"), partitions=("holdout",),
                                                                  reuse_identical=False), strict=False)


def test_holdout_events_credit_winning_recipes_and_flag_regressions_and_false_positives():
    bm = make_bench()
    holdout = [s for s in bm.by_partition("holdout")]
    pos = [s for s in holdout if s.positive]
    neg = [s for s in holdout if not s.positive]
    assert len(pos) >= 3 and neg
    lost, fixed, plain = pos[0], pos[1], pos[2]

    def fn(spec, config):
        fid = "f-" + spec.id
        if config.id == "A":
            return [rec(fid, verified=(spec.id == lost.id), proven=(spec.id == lost.id))]
        if spec.id == lost.id:                                   # A succeeded, D lost it: a regression
            return [rec(fid, verified=False, consulted=[RID_X, RID_Y], recipes=[(RID_X, "accelerated")])]
        if spec.id == fixed.id:                                  # D verified through RID_X and fixed through RID_Y
            return [rec(fid, verified=True, proven=True, recipes=[(RID_X, "enabled")], fix_recipe_=(RID_Y, "enabled"),
                        consulted=[RID_X, RID_Y])]
        if spec in neg:                                          # a false positive on a negative repository
            return [rec(fid, verified=True, recipes=[(RID_X, "enabled")], consulted=[RID_X])]
        return [rec(fid, verified=False, consulted=[RID_X], recipes=[(RID_X, "rejected")])]

    result = experiment(bm, fn)
    kinds = {RID_X: "exploit", RID_Y: "fix"}
    events = seed.holdout_events(result, bm, kinds, {}, "D")
    assert events and all(e.partition == "holdout" and e.repository in {s.id for s in holdout} for e in events)
    by = lambda repo, rid: [e for e in events if e.repository == repo and e.recipe_id == rid]  # noqa: E731

    win = by(fixed.id, RID_X)[0]
    assert win.passed("exploit") and win.label == "positive" and win.accelerated      # A had not verified it
    assert by(fixed.id, RID_Y)[0].passed("fix")
    lost_events = by(lost.id, RID_X)
    assert lost_events and all(e.regression for e in lost_events) and not any(e.passed("exploit") for e in lost_events)
    assert all(e.regression for e in by(lost.id, RID_Y))                              # every consulted recipe is flagged
    rejected = by(plain.id, RID_X)[0]
    assert rejected.matched and not rejected.attempted and not rejected.claimed_success()
    for spec_ in neg:
        for e in by(spec_.id, RID_X):
            assert e.label == "negative" and e.published and e.passed("exploit")         # quarantine material
    # a recipe outside the kinds map (guidance noise) never produces events
    assert not seed.holdout_events(result, bm, {}, {}, "D")
    # train repositories never produce holdout events
    assert all(e.repository not in {s.id for s in bm.by_partition("train")} for e in events)


# --------------------------------------------------------------------------------------------
# promotion rounds against the real governance
# --------------------------------------------------------------------------------------------

def ev(recipe, repo, shape, *, partition="train", label="positive", **flags):
    base = dict(matched=True, attempted=True, sink_reached=True, oracle_verified=True)
    if recipe["kind"] == "fix":
        base = dict(matched=True, attempted=True, fix_materialized=True, fix_proven=True)
    base.update(flags)
    return OutcomeEvent(recipe_id=recipe["id"], kind=recipe["kind"], repository=repo, repository_shape=shape,
                        partition=partition, label=label, run_id="r", finding_id="f-" + repo,
                        applicability={k: str(v) for k, v in recipe["applicability"].items()}, **base)


def neg_ev(recipe, repo, **flags):
    return OutcomeEvent(recipe_id=recipe["id"], kind=recipe["kind"], repository=repo, repository_shape="shape-n",
                        partition="train", label="negative", matched=True, run_id="r", finding_id="n-" + repo, **flags)


@pytest.fixture()
def live(tmp_path):
    root = tmp_path / "corpus"
    root.mkdir()
    corpus_mod.write_manifest(root)
    (tmp_path / "stage").mkdir()
    return root


def rounds(recipe, events, negatives, live, stage, *, check=None):
    first = seed._promote_round(recipe, events, negatives, live, stage, "candidate", [])
    second = seed._promote_round(corpus_mod.load_corpus(live).find(recipe["id"]).recipe, events, negatives, live, stage,
                                 "stable", [], check, min_train_shapes=2) if first.get("maturity") else None
    return first, second


def good_events(recipe):
    return [ev(recipe, "train-a", "shape-1"), ev(recipe, "train-b", "shape-2"),
            ev(recipe, "hold-a", "shape-3", partition="holdout"), neg_ev(recipe, "train-n")]


def valid_fix_recipe():
    return fix_recipe(params={"reject_leading_dash": False})


@pytest.mark.parametrize("make", [exploit_recipe, valid_fix_recipe])
def test_a_recipe_with_all_evidence_goes_guidance_to_candidate_to_stable(make, live, tmp_path):
    recipe = make()
    first, second = rounds(recipe, good_events(recipe), 1, live, tmp_path / "stage")
    assert first["review"] == "approve" and first["maturity"] == "candidate"        # one level per round
    assert second["maturity"] == "stable" and second["action"] == "promote"
    stored = corpus_mod.load_corpus(live).find(recipe["id"])
    assert stored.effective_maturity == "stable"                                        # also from persisted aggregates
    assert governance.compute_maturity(stored.recipe).effective == "stable"
    assert corpus_mod.verify_manifest(corpus_mod.load_corpus(live)) == []
    assert stored.recipe["gates"]["holdout_passed"] is True and stored.recipe["gates"]["peer_reviewed"] is True
    assert stored.recipe["stats"]["independent_shapes"] >= 2


def test_without_a_holdout_pass_a_recipe_stays_candidate(live, tmp_path):
    recipe = exploit_recipe()
    events = [e for e in good_events(recipe) if e.partition != "holdout"]
    first, second = rounds(recipe, events, 1, live, tmp_path / "stage")
    assert first["maturity"] == "candidate" and second["maturity"] == "candidate"
    assert governance.R_HOLDOUT in second["reasons"] and second["action"] == "hold"


def test_with_a_single_repository_shape_a_recipe_stays_candidate(live, tmp_path):
    recipe = exploit_recipe()
    events = [ev(recipe, "train-a", "shape-1"), ev(recipe, "train-b", "shape-1"),
              ev(recipe, "hold-a", "shape-3", partition="holdout"), neg_ev(recipe, "train-n")]
    first, second = rounds(recipe, events, 1, live, tmp_path / "stage")
    # the governance gate alone would count the holdout repository as a second shape; seeding insists that the
    # derivation itself rests on two independent TRAIN shapes
    assert second["maturity"] == "candidate" and second["action"] == "hold"
    assert second["reasons"] == ["insufficient-train-shapes"]
    assert corpus_mod.load_corpus(live).find(recipe["id"]).effective_maturity == "candidate"
    assert seed.train_shapes(recipe, events) == 1
    assert seed.train_shapes(recipe, good_events(recipe)) == 2


def test_without_an_observed_negative_fixture_a_recipe_stays_guidance(live, tmp_path):
    recipe = exploit_recipe()
    first = seed._promote_round(recipe, good_events(recipe), 0, live, tmp_path / "stage", "candidate", [])
    # the review itself passes only with a guidance-tier outcome: fixtures are missing -> blocked, nothing promoted
    assert first["action"] == "review-blocked" and "fixtures-missing" in first["reasons"]
    assert corpus_mod.load_corpus(live).find(recipe["id"]) is None


def test_a_published_false_positive_or_a_regression_quarantines(live, tmp_path):
    recipe = exploit_recipe()
    false_positive = good_events(recipe) + [ev(recipe, "hold-n", "shape-n", partition="holdout", label="negative",
                                               published=True)]
    first, second = rounds(recipe, false_positive, 1, live, tmp_path / "stage")
    assert first["action"] in ("quarantine", "review-blocked", "refused") or first.get("maturity") == "quarantined"
    stored = corpus_mod.load_corpus(live).find(recipe["id"])
    assert stored is None or stored.effective_maturity == "quarantined"
    assert second is None or second.get("maturity") != "stable"

    other = valid_fix_recipe()
    regressed = good_events(other) + [ev(other, "hold-r", "shape-4", partition="holdout", regression=True,
                                         fix_proven=False, fix_materialized=False)]
    a, b = rounds(other, regressed, 1, live, tmp_path / "stage")
    stored = corpus_mod.load_corpus(live).find(other["id"])
    assert stored is None or stored.effective_maturity != "stable"
    assert b is None or b.get("maturity") != "stable"


def test_a_regression_of_an_existing_stable_recipe_blocks_stable(live, tmp_path):
    recipe = exploit_recipe()
    first = seed._promote_round(recipe, good_events(recipe), 1, live, tmp_path / "stage", "candidate", [])
    assert first["maturity"] == "candidate"
    live_recipe = corpus_mod.load_corpus(live).find(recipe["id"]).recipe
    second = seed._promote_round(live_recipe, good_events(recipe), 1, live, tmp_path / "stage", "stable", [],
                                 lambda recipes, corpus: ["f" * 16])
    assert second["maturity"] != "stable"
    assert corpus_mod.load_corpus(live).find(recipe["id"]).effective_maturity != "stable"


def test_fixtures_are_recorded_observations_bound_to_the_recipe_sha():
    recipe = exploit_recipe()
    events = good_events(recipe)
    fixtures = seed._fixtures(recipe, events, 1)
    assert [(f.polarity, f.data["outcome"]) for f in fixtures] == [("positive", "verified"), ("negative", "not-reproduced")]
    assert all(f.data["recipe_sha256"] == canonical_sha256(recipe) for f in fixtures)
    assert [f.polarity for f in seed._fixtures(recipe, events, 0)] == ["positive"]            # no negative observed
    assert [f.polarity for f in seed._fixtures(recipe, [neg_ev(recipe, "x")], 1)] == ["negative"]   # no positive pass
    fix = valid_fix_recipe()
    assert seed._fixtures(fix, [ev(fix, "a", "s")], 1)[0].data["outcome"] == "proven"


# --------------------------------------------------------------------------------------------
# writing, determinism, command line
# --------------------------------------------------------------------------------------------

def promoted_corpus(tmp_path: Path):
    live_dir = tmp_path / "scratch"
    live_dir.mkdir(parents=True)
    corpus_mod.write_manifest(live_dir)
    (tmp_path / "st").mkdir()
    recipe = exploit_recipe()
    rounds(recipe, good_events(recipe), 1, live_dir, tmp_path / "st")
    return live_dir, recipe


def test_write_corpus_copies_validated_recipes_idempotently_and_keeps_the_manifest_consistent(tmp_path):
    source, recipe = promoted_corpus(tmp_path)
    target = tmp_path / "target"
    assert seed.write_corpus(source, target, [recipe["id"]]) == [recipe["id"]]
    first = (target / "exploit-recipes" / "recipes" / "command-injection" / (recipe["id"] + ".json")).read_bytes()
    manifest_first = (target / "manifest.json").read_bytes()
    assert seed.write_corpus(source, target, [recipe["id"]]) == [recipe["id"]]                 # idempotent, byte-identical
    assert (target / "exploit-recipes" / "recipes" / "command-injection" / (recipe["id"] + ".json")).read_bytes() == first
    assert (target / "manifest.json").read_bytes() == manifest_first
    loaded = corpus_mod.load_corpus(target)
    assert loaded.find(recipe["id"]).effective_maturity == "stable" and corpus_mod.verify_manifest(loaded) == []
    with pytest.raises(KeyError):
        seed.write_corpus(source, target, ["f" * 16])


def test_writing_never_deletes_recipes_it_did_not_derive(tmp_path):
    source, recipe = promoted_corpus(tmp_path)
    target = tmp_path / "target"
    other = valid_fix_recipe()
    corpus_mod.save_recipe(target, other)
    seed.write_corpus(source, target, [recipe["id"]])
    assert corpus_mod.load_corpus(target).find(other["id"]) is not None


def test_promotion_rounds_are_deterministic(tmp_path):
    outputs = []
    for n in range(2):
        source, recipe = promoted_corpus(tmp_path / ("run%d" % n))
        outputs.append(corpus_mod.load_corpus(source).find(recipe["id"]).recipe)
    assert json.dumps(outputs[0], sort_keys=True) == json.dumps(outputs[1], sort_keys=True)


def test_negative_trial_events_use_the_matching_rules(monkeypatch, tmp_path):
    """``negative_trials`` observes a negative only for a recipe that matched a finding of a negative repository."""
    bm = make_bench()
    train_neg = [s for s in bm.by_partition("train") if not s.positive]
    assert train_neg
    recipe = exploit_recipe()
    recipe["applicability"] = dict(recipe["applicability"], framework="flask")
    recipe = with_id({k: v for k, v in recipe.items() if k != "id"})
    desc = descriptor()
    assert matching.match_recipe(recipe, matching.facts_from_descriptor(desc, framework="flask")).matched

    def fake_capture(benchmark, spec, config_id, opts, work, **kw):
        record = RepoRun(spec.id, config_id, findings=[rec(desc.finding_id, verified=(spec.id == train_neg[0].id),
                                                           recipes=[(recipe["id"], "accelerated")])])
        result = type("R", (), {"verification": {}, "fixes": {}})()
        return record, [desc], result

    monkeypatch.setattr(seed, "_capture", fake_capture)
    events, observed = seed.negative_trials(bm, [recipe], seed.SeedOptions(), tmp_path)
    by_repo = {e.repository: e for e in events}
    assert by_repo[train_neg[0].id].published and by_repo[train_neg[0].id].passed("exploit")     # a false publication
    clean = [s for s in train_neg[1:]]
    assert all(not by_repo[s.id].published and by_repo[s.id].attempted for s in clean)
    assert observed[recipe["id"]] == len(clean)                                                # only clean observations count


# --------------------------------------------------------------------------------------------
# the whole flow with the engine replaced by deterministic fakes
# --------------------------------------------------------------------------------------------

class Orchestra:
    """Wires ``seed_corpus`` to fakes: derivation (candidates), negative trials, the experiment runner, the gate."""

    def __init__(self, tmp_path, monkeypatch, *, train_shapes=2, regression=False, gate_ok=True, holdout_win=True,
                 negative_observed=1, false_positive=False):
        from pyspector.evolve.benchmark import save_benchmark

        self.bm = make_bench()
        self.tmp = tmp_path
        self.bench_path = save_benchmark(self.bm, tmp_path / "benchmark.json")
        self.recipe = exploit_recipe()
        self.recipe = with_id({k: v for k, v in self.recipe.items() if k != "id"})
        train = [s for s in self.bm.by_partition("train") if s.positive]
        cands = []
        for index in range(2):
            shape = "shape-%d" % (index if train_shapes == 2 else 0)
            cands.append(candidate_for(self.recipe, train[index].id, shape))
        merged = anonymize.cluster_candidates(cands)[0] if len(cands) == 2 else cands[0]
        self.candidate = merged
        self.regression, self.gate_ok, self.holdout_win = regression, gate_ok, holdout_win
        self.negative_observed, self.false_positive = negative_observed, false_positive
        self.gate_calls = []
        self.corpus = tmp_path / "packaged"
        monkeypatch.setattr(seed, "derive_evidence", lambda bench, opts, work, report: ([], {}))
        monkeypatch.setattr(anonymize, "anonymize_runs",
                            lambda runs, **kw: anonymize.AnonymizeResult(candidates=[merged], skipped=[("fix", "x")]))
        monkeypatch.setattr(seed, "negative_trials", self.negative_trials)
        monkeypatch.setattr(seed, "PipelineRunner", lambda benchmark, **kw: self)
        monkeypatch.setattr(seed, "holdout_gate", self.gate)

    def negative_trials(self, bench, recipes, opts, work):
        rid = str(recipes[0]["id"])
        events = [neg_ev(recipes[0], "train-neg", published=self.false_positive,
                         **({"sink_reached": True, "oracle_verified": True} if self.false_positive else {}))]
        return events, ({rid: self.negative_observed} if self.negative_observed else {})

    def run(self, spec, config, ctx):                      # the experiment runner (Runner protocol)
        rid = self.recipe["id"]
        findings = []
        fid = "f-" + spec.id
        if config.id == "A":
            lost = self.regression and spec.positive and spec.id == self.lost_repo()
            findings.append(rec(fid, verified=bool(lost)))
        elif spec.positive and spec.id != self.lost_repo():
            win = self.holdout_win
            findings.append(rec(fid, verified=win, recipes=[(rid, "enabled")] if win else [], consulted=[rid]))
        elif spec.positive:
            findings.append(rec(fid, verified=not self.regression, consulted=[rid], recipes=[(rid, "accelerated")]))
        else:
            findings.append(rec(fid, verified=False, consulted=[rid], recipes=[(rid, "accelerated")]))
        return RepoRun(spec.id, config.id, findings=findings)

    def lost_repo(self):
        return sorted(s.id for s in self.bm.by_partition("holdout") if s.positive)[0]

    def gate(self, corpus_dir, manifest, strict=True, **kw):
        self.gate_calls.append(corpus_mod.load_corpus(corpus_dir))
        return {"passed": self.gate_ok, "reasons": [] if self.gate_ok else ["holdout-yield-lift: fake"],
                "metrics": {"acceptance": {"lift": {"improved_repositories": ["x"]}}}}

    def options(self, **over):
        return seed.SeedOptions(benchmark=self.bench_path, corpus_dir=self.corpus, runtime="local",
                                work_dir=self.tmp / "work", **over)


def test_the_whole_flow_writes_only_stable_recipes_after_the_gate_and_records_the_derivation(tmp_path, monkeypatch):
    o = Orchestra(tmp_path, monkeypatch)
    report = seed.seed_corpus(o.options(write=True))
    rid = o.recipe["id"]
    assert report.stable == [rid] and report.written == [rid] and report.gate["passed"]
    assert [row["maturity"] for row in report.rounds] == ["candidate", "stable"]              # one level per round
    assert report.skipped == [("fix", "x")] and report.candidates[0]["id"] == rid
    written = corpus_mod.load_corpus(o.corpus)
    assert written.find(rid).effective_maturity == "stable" and corpus_mod.verify_manifest(written) == []
    # the gate saw exactly the stable subset
    assert [i.id for i in o.gate_calls[0].all()] == [rid] and o.gate_calls[0].find(rid).effective_maturity == "stable"
    # the derivation is recorded as repository tokens, and only for train repositories
    from pyspector.evolve.benchmark import load_benchmark

    saved = load_benchmark(o.bench_path)
    train_tokens = {s.repository_token for s in saved.by_partition("train")}
    assert set(saved.manifest.derived_from[rid]) <= train_tokens and saved.manifest.derived_from[rid]
    assert any("holdout lift" in note for note in report.notes)


def test_a_dry_run_writes_nothing(tmp_path, monkeypatch):
    o = Orchestra(tmp_path, monkeypatch)
    before = o.bench_path.read_bytes()
    report = seed.seed_corpus(o.options(write=False))
    assert report.stable and report.written == [] and not o.corpus.exists()
    assert o.bench_path.read_bytes() == before                                                # not even the derivation


def test_nothing_is_written_when_the_gate_fails(tmp_path, monkeypatch):
    o = Orchestra(tmp_path, monkeypatch, gate_ok=False)
    report = seed.seed_corpus(o.options(write=True))
    assert report.stable and not report.gate["passed"] and report.written == [] and not o.corpus.exists()
    assert any("nothing written" in n for n in report.notes)
    skipped = seed.seed_corpus(o.options(write=True, run_gate=False))                         # --no-gate (not for releases)
    assert skipped.written == [o.recipe["id"]]


def test_a_resumed_run_skips_derivation_and_runs_only_the_gate_and_the_write(tmp_path, monkeypatch):
    o = Orchestra(tmp_path, monkeypatch, gate_ok=False)
    first = seed.seed_corpus(o.options(write=True))
    assert first.written == [] and (o.tmp / "work" / "state.json").is_file()
    o.gate_ok = True

    def boom(*a, **k):
        raise AssertionError("derivation must not run when resuming")

    monkeypatch.setattr(seed, "derive_evidence", boom)
    monkeypatch.setattr(seed, "negative_trials", boom)
    resumed = seed.seed_corpus(o.options(write=True, resume=True))
    rid = o.recipe["id"]
    assert resumed.written == [rid] and resumed.stable == [rid] and resumed.gate["passed"]
    assert resumed.candidates == first.candidates and resumed.rounds == first.rounds
    assert any("resumed" in n for n in resumed.notes)
    from pyspector.evolve.benchmark import load_benchmark

    assert load_benchmark(o.bench_path).manifest.derived_from[rid]                     # the derivation survived the resume


def test_a_holdout_regression_keeps_the_recipe_from_stable_and_names_it(tmp_path, monkeypatch):
    o = Orchestra(tmp_path, monkeypatch, regression=True)
    report = seed.seed_corpus(o.options(write=True))
    assert report.stable == [] and report.written == [] and report.gate["reasons"] == ["no recipe reached stable"]
    assert o.recipe["id"] in " ".join(report.notes)                      # the responsible recipe is identified
    assert report.recipes[o.recipe["id"]]["maturity"] == "quarantined"


def test_without_a_holdout_win_the_recipe_stays_candidate_and_is_not_written_by_default(tmp_path, monkeypatch):
    o = Orchestra(tmp_path, monkeypatch, holdout_win=False)
    report = seed.seed_corpus(o.options(write=True))
    assert report.recipes[o.recipe["id"]]["maturity"] == "candidate" and report.stable == [] and report.written == []
    kept = seed.seed_corpus(o.options(write=True, keep_nonstable=True, run_gate=False))
    assert kept.written == [o.recipe["id"]]
    assert corpus_mod.load_corpus(o.corpus).find(o.recipe["id"]).effective_maturity == "candidate"


def test_a_single_train_shape_or_a_false_publication_never_reaches_stable(tmp_path, monkeypatch):
    one = Orchestra(tmp_path / "one", monkeypatch, train_shapes=1)
    assert one.tmp.mkdir(parents=True, exist_ok=True) is None
    report = seed.seed_corpus(one.options(write=True))
    assert report.recipes[one.recipe["id"]]["maturity"] == "candidate" and report.stable == []
    assert report.rounds[-1]["reasons"] == ["insufficient-train-shapes"]
    bad = Orchestra(tmp_path / "bad", monkeypatch, false_positive=True)
    bad.tmp.mkdir(parents=True, exist_ok=True)
    report = seed.seed_corpus(bad.options(write=True))
    assert report.stable == [] and report.written == []
    stored = report.recipes.get(bad.recipe["id"])
    assert stored is None or stored["maturity"] in ("quarantined", "guidance")


def test_without_an_observed_negative_nothing_is_promoted(tmp_path, monkeypatch):
    o = Orchestra(tmp_path, monkeypatch, negative_observed=0)
    report = seed.seed_corpus(o.options(write=True))
    assert report.stable == [] and report.recipes == {}                                      # blocked at the first review
    assert report.rounds[0]["action"] == "review-blocked" and "fixtures-missing" in report.rounds[0]["reasons"]


def test_cli_help_and_failure_modes(tmp_path, capsys):
    with pytest.raises(SystemExit) as stop:
        seed.main(["--help"])
    assert stop.value.code == 0
    text = capsys.readouterr().out
    for flag in ("--write", "--runtime", "--work-dir", "--keep-nonstable", "--no-gate", "--benchmark", "--jobs"):
        assert flag in text
    assert seed.main(["--benchmark", str(tmp_path / "missing.json"), "--runtime", "local"]) == 2
