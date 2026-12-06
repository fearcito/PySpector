"""A MINI benchmark through the experiment harness for real: the real scan -> verify -> fix pipeline (local
sandbox, ``PYSPECTOR_DISPOSABLE=1``) on four repositories, configurations A (no recipes) and D (exploit + fix
recipes), a corpus of two stable recipes.

What it proves
    * the lift comes from genuine engine behaviour: the exploit recipe makes the engine try the
      ``encode-as-base64`` request variant that the native planner has no strategy for, the fix recipe
      parameterises ``safe-parse-instead-of-eval`` where the operator refuses under its automatic parameters;
    * a control repository (the native pipeline already handles it) and a negative repository (shell-quoted
      value) are not changed by the recipes: no regression, no false positive, no incorrect fix;
    * the metrics wiring: verified exploits, proven fixes, static recall, cold/warm labels, local runtime =
      zero Docker minutes, alternated configuration order, acceptance rules, the JSON/markdown outputs and the
      release gate (fails on an empty corpus, passes with the recipes).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import experiment as xp
from pyspector.evolve import governance, regressions
from pyspector.evolve.benchmark import Expected, RepoSpec, build_benchmark
from pyspector.evolve.canonical import with_id
from pyspector.evolve.stats import OutcomeEvent

REPO = Path(__file__).resolve().parent.parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "apps"

LIFT_EXPLOIT = "flask-gen-b64-query"
LIFT_FIX = "fastapi-gen-eval-data"
CONTROL = "flask-cmd-basic"
NEGATIVE = "flask-gen-b64-query-safe"


def specs():
    def make(rid, fixture, family, shape, label, expected, entry, flow, source, lift=""):
        return RepoSpec(id=rid, fixture=fixture, framework=fixture.split("/")[0], family=family, shape=shape,
                        label=label, expected=expected, entry_shape=entry, flow_shape=flow, source_kind=source,
                        lift=lift)

    return [
        make(LIFT_EXPLOIT, "flask/gen_b64_query", "command-injection", "b64", "positive", Expected(1, 1, 0),
             "query-field", "concat", "http-query", "exploit"),
        make(LIFT_FIX, "fastapi/gen_eval_data", "code-injection", "eval-data", "positive", Expected(1, 1, 1),
             "query-field", "direct", "http-query", "fix"),
        make(CONTROL, "flask/cmd_basic", "command-injection", "cmd", "positive", Expected(1, 1, 1),
             "query-field", "concat", "http-query"),
        make(NEGATIVE, "flask/gen_b64_query_safe", "command-injection", "b64-safe", "negative", Expected(0, 0, 0),
             "query-field", "concat", "http-query"),
    ]


def holdout_seed(names):
    """The first salt that puts every repository of ``names`` into the holdout (a stable, structural choice)."""
    for n in range(1, 5000):
        seed = "mini-%d" % n
        if all(regressions.partition_of(name, seed, 60) == "holdout" for name in names):
            return seed
    raise AssertionError("no salt found")


def stable(recipe):
    recipe = dict(recipe, maturity="candidate")
    recipe = with_id({k: v for k, v in recipe.items() if k != "id"})
    events = [
        OutcomeEvent(recipe_id=recipe["id"], kind=recipe["kind"], repository=r, repository_shape=s, partition=p,
                     label="positive", **flags)
        for r, s, p, flags in (
            ("t-a", "s1", "train", {}), ("t-b", "s2", "train", {}), ("h-a", "s3", "holdout", {}))
        for flags in [({"sink_reached": True, "oracle_verified": True} if recipe["kind"] == "exploit"
                       else {"fix_materialized": True, "fix_proven": True})]
    ] + [OutcomeEvent(recipe_id=recipe["id"], kind=recipe["kind"], label="negative", repository="t-n", matched=True,
                      rejected="precondition")]
    attestation = {"schema_version": 1, "policy": governance.ATTESTATION_POLICY, "approved": True,
                   "recipe_sha256": governance.artifact_sha256(recipe), "reviewer": {"id": "mini-test"},
                   "checks": {name: True for name in governance.ATTESTATION_CHECKS}}
    bundle = governance.EvidenceBundle(events=events, positive_fixtures=1, negative_fixtures=1, attestation=attestation)
    out = governance.updated_recipe(recipe, bundle, governance.evaluate_promotion(recipe, bundle))
    assert governance.effective_maturity(out) == "stable"
    return out


@pytest.fixture(scope="module")
def corpus_dir(tmp_path_factory):
    root = tmp_path_factory.mktemp("mini-corpus")
    exploit = stable({
        "schema_version": 2, "kind": "exploit",
        "applicability": {"class": "command-injection", "sink_family": "os-system", "source_kind": "http-query",
                          "entry_shape": "query-field", "flow_shape": "concat"},
        "operators": ["encode-as-base64"],
        "controls": ["planned-sink-marker", "oracle-observed", "negative-control"],
        "preconditions": ["source-is-request-driven", "route-resolved"],
        "negative_constraints": ["authentication-required"], "maturity": "candidate"})
    fix = stable({
        "schema_version": 2, "kind": "fix",
        "applicability": {"class": "code-injection", "sink_family": "eval", "source_kind": "http-query",
                          "flow_shape": "direct"},
        "operator": "safe-parse-instead-of-eval", "params": {"parser": "literal"},
        "preconditions": ["argument-is-directly-tainted", "sink-call-resolved"],
        "negative_constraints": ["argument-is-sanitized"],
        "proof": ["original-exploit-blocked", "benign-control-preserved"], "maturity": "candidate"})
    for recipe in (exploit, fix):
        corpus_mod.save_recipe(root, recipe)
    loaded = corpus_mod.load_corpus(root)
    assert loaded.validate() == {} and len(loaded.select("exploit")) == 1 and len(loaded.select("fix")) == 1
    return root


@pytest.fixture(scope="module")
def bench():
    items = specs()
    return build_benchmark(items, seed=holdout_seed([s.id for s in items]), holdout_percent=60, fixtures_dir=FIXTURES)


@pytest.fixture(scope="module")
def result(bench, corpus_dir, tmp_path_factory):
    import os

    os.environ["PYSPECTOR_DISPOSABLE"] = "1"
    try:
        work = tmp_path_factory.mktemp("mini-work")
        runner = xp.PipelineRunner(bench, corpus_dir=corpus_dir, runtime="local", work_root=work)
        options = xp.ExperimentOptions(configs=("A", "D"), partitions=("holdout",), reuse_identical=False)
        return xp.run_experiment(bench, runner, options=options, corpus=corpus_mod.load_corpus(corpus_dir))
    finally:
        os.environ.pop("PYSPECTOR_DISPOSABLE", None)


def records(result, config):
    return {r.repo_id: r for r in result.runs[config]}


def test_the_split_puts_every_mini_repository_on_the_holdout_side(bench, result):
    assert {s.partition for s in bench.repos} == {"holdout"}
    assert {r.repo_id for r in result.runs["A"]} == {s.id for s in bench.repos}
    assert not result.skipped and not any(r.error for runs in result.runs.values() for r in runs)


def test_the_exploit_recipe_reaches_the_encoded_sink_the_native_planner_cannot(result):
    a, d = records(result, "A")[LIFT_EXPLOIT], records(result, "D")[LIFT_EXPLOIT]
    assert [f.verified for f in a.findings] == [False] and [f.verified for f in d.findings] == [True]
    finding = d.findings[0]
    assert finding.t_verified_s is not None and finding.sink_hit and finding.attempts == 1
    assert [role for _, role in finding.exploit_recipes] == ["enabled"]            # attributed to the recipe
    assert a.findings[0].exploit_recipes == []                                     # the baseline consulted none


def test_the_fix_recipe_proves_a_fix_where_the_native_operator_refuses(result):
    a, d = records(result, "A")[LIFT_FIX], records(result, "D")[LIFT_FIX]
    assert a.findings[0].verified and d.findings[0].verified                       # the exploit itself is native
    assert (a.findings[0].fix_outcome, a.findings[0].fix_proven) == ("no-safe-fix", False)
    assert (d.findings[0].fix_outcome, d.findings[0].fix_proven) == ("proven", True)
    assert d.findings[0].fix_recipe is not None and d.findings[0].fix_recipe[1] == "enabled"
    assert d.findings[0].t_fix_s is not None and d.findings[0].fix_operator == "safe-parse-instead-of-eval"


def test_control_and_negative_repositories_are_untouched(result):
    for rid in (CONTROL, NEGATIVE):
        a, d = records(result, "A")[rid], records(result, "D")[rid]
        assert [(f.verified, f.fix_proven) for f in a.findings] == [(f.verified, f.fix_proven) for f in d.findings]
    control = [f for f in records(result, "D")[CONTROL].findings if f.classification == "causal"]
    assert [(f.verified, f.fix_proven) for f in control] == [(True, True)]
    assert not any(f.verified or f.fix_proven for f in records(result, "D")[NEGATIVE].findings)


def test_metrics_wiring(result):
    holdout = result.metrics["holdout"]
    a, d = holdout["A"], holdout["D"]
    assert (a["verified_exploits"], d["verified_exploits"]) == (2, 3)               # control + fix shape  /  + b64
    assert (a["proven_fixes"], d["proven_fixes"]) == (1, 2)
    assert a["static_recall"] == d["static_recall"] == 1.0                           # recipes never lose a candidate
    assert a["false_positive_publications"] == d["false_positive_publications"] == 0
    assert a["incorrect_fixes_attached"] == d["incorrect_fixes_attached"] == 0
    assert a["benign_control_regressions"] == d["benign_control_regressions"] == 0
    assert d["docker_minutes"] == 0 and d["docker_minutes_per_result"] is None or d["docker_minutes_per_result"] == 0
    assert d["operational_failure_rate"] == 0 and d["timeout_rate"] == 0
    assert d["time_to_first_verified_s"]["n"] >= 1 and d["time_to_first_proven_fix_s"]["n"] >= 1
    assert d["verified_exploits_per_hour"] > 0 and d["proven_fixes_per_hour"] > 0
    assert d["duration_s"]["p50"] is not None and d["duration_s"]["p95"] >= d["duration_s"]["p50"]
    # cold vs warm are separate: the first execution of every repository is cold, the second warm
    cold = [r for runs in result.runs.values() for r in runs if r.temperature == "cold"]
    warm = [r for runs in result.runs.values() for r in runs if r.temperature == "warm"]
    assert len(cold) == len(warm) == 4
    assert d["duration_cold_s"]["n"] + d["duration_warm_s"]["n"] == 4
    # the local runtime consumed no Docker time
    assert all(r.runtime == "local" and r.docker_seconds == 0 for runs in result.runs.values() for r in runs)


def test_configuration_order_alternates_between_repositories(result):
    orders = [entry["order"] for entry in result.order]
    assert orders[0] == ["A", "D"] and orders[1] == ["D", "A"] and orders[2] == ["A", "D"]
    cold_first = {r.repo_id: r.config for runs in result.runs.values() for r in runs if r.temperature == "cold"}
    assert set(cold_first.values()) == {"A", "D"}                                    # not always the same configuration


def test_acceptance_rules_pass_and_attribute_the_lift_to_the_recipes(result, corpus_dir):
    acc = result.acceptance
    rules = {r["rule"]: r for r in acc.rules}
    assert rules["false-positive-publications"]["passed"] and rules["incorrect-published-fixes"]["passed"]
    assert rules["static-recall"]["passed"] and rules["regressions"]["passed"] and rules["leakage"]["passed"]
    assert rules["holdout-yield-lift"]["passed"], rules["holdout-yield-lift"]["detail"]
    assert rules["runtime-lift"]["passed"], rules["runtime-lift"]["detail"]
    assert sorted(acc.lift["improved_repositories"]) == sorted([LIFT_EXPLOIT, LIFT_FIX])
    by_recipe = result.contributions["by_recipe"]
    exploit_id = corpus_mod.load_corpus(corpus_dir).select("exploit")[0].id
    fix_id = corpus_mod.load_corpus(corpus_dir).select("fix")[0].id
    assert by_recipe[exploit_id]["verified_enabled"] == 1 and by_recipe[fix_id]["fixes_enabled"] == 1
    assert acc.regressions == [] and acc.quarantine_proposals == []
    shapes = result.contributions["by_shape"]
    assert shapes["flask/b64"]["verified_enabled"] == 1 and shapes["fastapi/eval-data"]["fixes_enabled"] == 1


def test_outputs_are_json_and_markdown(result):
    document = json.loads(json.dumps(result.to_dict()))
    assert document["acceptance"]["passed"] and set(document["runs"]) == {"A", "D"}
    text = xp.render_markdown(result)
    for heading in ("Acceptance: PASSED", "Metrics - holdout repositories", "Contribution by recipe",
                    "Contribution by repository shape", "Order and temperature"):
        assert heading in text


def test_the_release_gate_fails_on_an_empty_corpus_and_passes_with_the_recipes(bench, corpus_dir, tmp_path,
                                                                                monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    empty = xp.holdout_gate(tmp_path / "empty-corpus", bench, runtime="local")
    assert not empty["passed"] and any(r.startswith("holdout-yield-lift") for r in empty["reasons"])
    options = xp.ExperimentOptions(configs=("A", "D"), partitions=("holdout",), reuse_identical=False)
    outcome = xp.holdout_gate(corpus_dir, bench, runtime="local", options=options, out_dir=tmp_path / "report")
    assert outcome["passed"], outcome["reasons"]
    assert outcome["metrics"]["acceptance"]["lift"]["improved_repositories"]
    assert (tmp_path / "report" / "experiment.json").is_file() and (tmp_path / "report" / "experiment.md").is_file()
