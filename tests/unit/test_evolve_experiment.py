"""Experiment harness: metric math (fake runner), acceptance rules, split/leakage, alternation, the recipe
book adapter, the bounded fix attempts, the report and the release gate.  Offline and deterministic."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest

from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import experiment as xp
from pyspector.evolve import regressions
from pyspector.evolve.benchmark import Benchmark, Expected, RepoSpec, build_benchmark
from pyspector.evolve.experiment import (
    CONFIGS,
    ExperimentOptions,
    FindingRecord,
    RepoRun,
    RunContext,
    compute_contributions,
    compute_metrics,
    config_order,
    evaluate_acceptance,
    find_regressions,
    percentile,
    run_experiment,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "apps"
RID_A = "a" * 16


def spec(rid: str, *, label: str = "positive", exp=(1, 1, 1), shape: str = "s", framework: str = "flask",
         fixture: str = "flask/cmd_basic") -> RepoSpec:
    return RepoSpec(id=rid, fixture=fixture, framework=framework, family="command-injection", shape=shape, label=label,
                    expected=Expected(*exp))


def bench(specs: List[RepoSpec], seed: str = "t-1", percent: int = 40) -> Benchmark:
    return build_benchmark(specs, seed=seed, holdout_percent=percent, fixtures_dir=FIXTURES)


def rec(fid: str = "f1", *, verified: bool = True, proven: bool = False, attempts: int = 1, t: Optional[float] = None,
        recipes: Any = (), consulted: Any = (), **kw: Any) -> FindingRecord:
    r = FindingRecord(finding_id=fid, family="command-injection", classification="causal",
                      outcome="verified" if verified else "not-reproduced", attempts=attempts, sink_hit=verified,
                      verified=verified, t_verified_s=t if verified else None, fix_proven=proven,
                      fix_materialized=proven, fix_outcome="proven" if proven else None,
                      exploit_recipes=list(recipes), consulted=list(consulted))
    for key, value in kw.items():
        setattr(r, key, value)
    return r


def run(repo: str, config: str = "A", findings: Optional[List[FindingRecord]] = None, duration: float = 10.0,
        **kw: Any) -> RepoRun:
    return RepoRun(repo_id=repo, config=config, duration_s=duration, findings=findings or [], **kw)


class FakeRunner:
    """Returns canned runs: ``table[(repo_id, config_id)]`` is a RepoRun or a callable (spec, config, ctx) -> RepoRun."""

    def __init__(self, table: Dict[Any, Any], default: Optional[Callable[..., RepoRun]] = None) -> None:
        self.table = table
        self.default = default
        self.calls: List[Any] = []

    def run(self, repo: RepoSpec, config: Any, ctx: RunContext) -> RepoRun:
        self.calls.append((repo.id, config.id, ctx))
        entry = self.table.get((repo.id, config.id))
        if entry is None and self.default is not None:
            entry = self.default
        if entry is None:
            return RepoRun(repo.id, config.id)
        return entry(repo, config, ctx) if callable(entry) else RepoRun.from_dict(entry.to_dict())


# --------------------------------------------------------------------------------------------
# alternation + percentile
# --------------------------------------------------------------------------------------------

def test_config_order_alternates_forward_and_reversed():
    assert config_order(0) == ["A", "B", "C", "D", "E"]
    assert config_order(1) == ["E", "D", "C", "B", "A"]
    assert config_order(2) == config_order(0)
    firsts = [config_order(i)[0] for i in range(4)]
    assert firsts == ["A", "E", "A", "E"]            # no configuration is always first (or always warm)
    assert config_order(1, ("A", "D")) == ["D", "A"]


def test_percentile_linear_interpolation_and_edges():
    assert percentile([], 50) is None
    assert percentile([7.0], 95) == 7.0
    assert percentile([1, 2, 3, 4], 50) == 2.5
    assert percentile([1, 2, 3, 4], 0) == 1 and percentile([1, 2, 3, 4], 100) == 4
    assert percentile([10, 20, 30, 40, 50], 95) == pytest.approx(48.0)
    assert percentile([5, 1, 3], 50) == 3                   # unsorted input
    with pytest.raises(ValueError):
        percentile([1, 2], 101)


# --------------------------------------------------------------------------------------------
# metric math
# --------------------------------------------------------------------------------------------

def test_compute_metrics_every_metric():
    specs = {"r1": spec("r1", exp=(3, 2, 1)), "r2": spec("r2", exp=(1, 1, 1)), "r3": spec("r3", label="negative", exp=(1, 0, 0))}
    runs = [
        run("r1", findings=[rec("a", t=3.0, proven=True, attempts=1, t_fix=None),
                            rec("b", t=5.0, attempts=2),
                            FindingRecord("c", "dos", "static-only", "static-only")],
            duration=20.0, temperature="cold", docker_seconds=60.0),
        run("r2", findings=[rec("d", t=9.0, proven=True, attempts=1)], duration=40.0, temperature="warm", docker_seconds=120.0),
        run("r3", findings=[rec("e", verified=False, attempts=3)], duration=60.0, temperature="warm", timed_out=True,
            startup_failure=True),
    ]
    runs[0].findings[0].t_fix_s = 12.0
    runs[1].findings[0].t_fix_s = 20.0
    m = compute_metrics(runs, specs)
    assert m["repos"] == 3
    assert m["static_candidates"] == 5 and m["causal_candidates"] == 4
    assert m["expected_static_candidates"] == 5
    assert m["static_recall"] == pytest.approx(4 / 5)       # r1 found 2 of 3, r2 1 of 1, r3 1 of 1 -> min(causal, expected)
    assert m["attempted_findings"] == 4 and m["sink_hit_rate"] == pytest.approx(3 / 4)
    assert m["verified_exploits"] == 3 and m["verified_exploit_rate"] == pytest.approx(3 / 4)
    assert m["time_to_first_verified_s"]["n"] == 2 and m["time_to_first_verified_s"]["median"] == pytest.approx(6.0)
    assert m["proven_fixes"] == 2 and m["proven_fixes_per_verified_exploit"] == pytest.approx(2 / 3)
    assert m["fix_attempts"] == 2 and m["fix_materialization_rate"] == 1.0
    assert m["time_to_first_proven_fix_s"]["median"] == pytest.approx(16.0)
    hours = 120.0 / 3600.0
    assert m["verified_exploits_per_hour"] == pytest.approx(3 / hours, rel=1e-4)
    assert m["proven_fixes_per_hour"] == pytest.approx(2 / hours, rel=1e-4)
    assert m["docker_minutes"] == pytest.approx(3.0)
    assert m["docker_minutes_per_result"] == pytest.approx(3.0 / 5)
    assert m["duration_s"]["p50"] == 40.0 and m["duration_s"]["p95"] == pytest.approx(58.0) and m["duration_s"]["total"] == 120.0
    assert m["duration_cold_s"]["n"] == 1 and m["duration_cold_s"]["p50"] == 20.0
    assert m["duration_warm_s"]["n"] == 2 and m["duration_warm_s"]["p50"] == 50.0
    assert m["timeout_rate"] == pytest.approx(1 / 3) and m["operational_failure_rate"] == pytest.approx(1 / 3)
    assert m["benign_control_regressions"] == 0
    assert m["false_positive_publications"] == 0 and m["incorrect_fixes_attached"] == 0


def test_compute_metrics_false_positives_incorrect_fixes_and_benign_regressions():
    specs = {"neg": spec("neg", label="negative", exp=(1, 0, 0)), "pos": spec("pos", exp=(1, 1, 1))}
    runs = [
        run("neg", findings=[rec("x", proven=True)]),                                  # verified + proven on a negative repo
        run("pos", findings=[rec("y", proven=True), rec("z", proven=True)]),            # 2 verified, 1 expected
    ]
    runs[1].findings.append(rec("w", verified=False, benign_regression=True, fix_claimed_proven_unsound=True))
    m = compute_metrics(runs, specs)
    assert m["false_positive_publications"] == 1 + 1
    assert m["incorrect_fixes_attached"] == (1 + 1) + 1       # excess proven fixes on both repos + one unsound claim
    assert m["benign_control_regressions"] == 1


def test_compute_metrics_empty_denominators_are_none_not_fake_numbers():
    m = compute_metrics([], {})
    for key in ("static_recall", "sink_hit_rate", "verified_exploit_rate", "fix_materialization_rate",
                "proven_fixes_per_verified_exploit", "verified_exploits_per_hour", "timeout_rate",
                "operational_failure_rate", "docker_minutes_per_result"):
        assert m[key] is None, key
    assert m["time_to_first_verified_s"]["median"] is None
    only_static = compute_metrics([run("r", findings=[FindingRecord("s", "dos", "static-only", "static-only")])], {})
    assert only_static["docker_minutes_per_result"] is None and only_static["verified_exploit_rate"] is None


def test_docker_minutes_are_zero_for_local_and_measured_for_docker():
    local = compute_metrics([run("r", findings=[rec("a")], runtime="local")], {})
    assert local["docker_minutes"] == 0.0 and local["docker_minutes_per_result"] == 0.0
    docker = compute_metrics([run("r", findings=[rec("a")], docker_seconds=90.0, runtime="docker")], {})
    assert docker["docker_minutes"] == pytest.approx(1.5) and docker["docker_minutes_per_result"] == pytest.approx(1.5)


def test_run_serialisation_round_trips():
    original = run("r", "D", [rec("a", proven=True, recipes=[("id1", "enabled")], consulted=["id1", "id2"], t=2.0)],
                   temperature="warm", reused_from=None, infra_errors=["x"], runtime="docker", docker_seconds=3.0)
    original.findings[0].fix_recipe = ("id3", "enabled")
    again = RepoRun.from_dict(json.loads(json.dumps(original.to_dict())))
    assert again.to_dict() == original.to_dict()
    assert again.findings[0].fix_recipe == ("id3", "enabled")


# --------------------------------------------------------------------------------------------
# contributions and regressions
# --------------------------------------------------------------------------------------------

def test_contributions_credit_the_enabling_recipe_and_the_shape():
    specs = {"r1": spec("r1", shape="header-borne"), "r2": spec("r2", shape="json-body")}
    runs = {
        "A": [run("r1", findings=[rec("a", verified=False)]), run("r2", findings=[rec("b", attempts=3)])],
        "D": [run("r1", "D", [rec("a", recipes=[("rec1", "enabled")], consulted=["rec1"])]),
              run("r2", "D", [rec("b", attempts=1, recipes=[("rec2", "accelerated")], consulted=["rec2"])])],
    }
    runs["D"][0].findings[0].fix_proven = True
    runs["D"][0].findings[0].fix_recipe = ("fix1", "enabled")
    c = compute_contributions(runs, specs)
    assert c["by_recipe"]["rec1"]["verified_enabled"] == 1
    assert c["by_recipe"]["rec2"]["verified_accelerated"] == 1 and c["by_recipe"]["rec2"]["verified_enabled"] == 0
    assert c["by_recipe"]["fix1"]["fixes_enabled"] == 1
    assert c["by_shape"]["flask/header-borne"]["verified_enabled"] == 1
    assert c["by_shape"]["flask/json-body"]["verified_accelerated"] == 1


def test_regressions_name_the_responsible_recipes_and_lost_fixes():
    specs = {"r1": spec("r1")}
    runs = {"A": [run("r1", findings=[rec("a", proven=True)])],
            "D": [run("r1", "D", [rec("a", proven=False, consulted=["bad1"], recipes=[("bad1", "accelerated")])])],
            "E": [run("r1", "E", [rec("a", proven=True)])]}
    regs = find_regressions(runs, specs)
    assert [(r["config"], r["kind"], r["recipes"]) for r in regs] == [("D", "fix", ["bad1"])]
    runs["D"][0].findings[0].verified = False
    kinds = sorted(r["kind"] for r in find_regressions(runs, specs))
    assert kinds == ["exploit", "fix"]


# --------------------------------------------------------------------------------------------
# acceptance rules
# --------------------------------------------------------------------------------------------

def acceptance_fixture():
    """Holdout: two positive repos (D finds one extra each), one negative; train repo irrelevant."""
    specs = {s.id: s for s in [spec("p1", exp=(1, 1, 0)), spec("p2", exp=(1, 1, 0)), spec("n1", label="negative", exp=(1, 0, 0))]}
    for s in specs.values():
        s.partition = "holdout"
    base = [run("p1", findings=[rec("a", verified=False)], duration=10), run("p2", findings=[rec("b", verified=False)], duration=10),
            run("n1", findings=[rec("c", verified=False)], duration=10)]
    better = [run("p1", "D", [rec("a", recipes=[("r1", "enabled")], consulted=["r1"])], duration=11),
              run("p2", "D", [rec("b", recipes=[("r1", "enabled")], consulted=["r1"])], duration=11),
              run("n1", "D", [rec("c", verified=False)], duration=10)]
    return specs, {"A": base, "D": better}


def rules_by_name(acc) -> Dict[str, Dict[str, Any]]:
    return {r["rule"]: r for r in acc.rules}


def test_acceptance_passes_when_every_rule_is_satisfied():
    specs, runs = acceptance_fixture()
    acc = evaluate_acceptance(runs, specs)
    assert acc.passed, acc.reasons
    assert acc.comparison == "D" and acc.lift["improved_repositories"] == ["p1", "p2"]
    names = rules_by_name(acc)
    for rule in ("measured", "false-positive-publications", "incorrect-published-fixes", "static-recall",
                 "holdout-yield-lift", "runtime-lift", "regressions", "holdout-coverage"):
        assert names[rule]["passed"], rule


def test_acceptance_no_baseline_fails_closed():
    acc = evaluate_acceptance({}, {})
    assert not acc.passed and acc.reasons == ["measured: no baseline (configuration A) runs"]


def test_acceptance_false_positive_publication_fails():
    specs, runs = acceptance_fixture()
    runs["D"][2].findings = [rec("c")]                              # verified on the negative repository
    acc = evaluate_acceptance(runs, specs)
    assert not acc.passed and not rules_by_name(acc)["false-positive-publications"]["passed"]
    assert rules_by_name(acc)["false-positive-publications"]["per_config"]["D"] == 1


def test_acceptance_incorrect_published_fix_fails():
    specs, runs = acceptance_fixture()
    runs["D"][0].findings[0].fix_proven = True                      # expected fix_proven is 0 on p1
    acc = evaluate_acceptance(runs, specs)
    assert not rules_by_name(acc)["incorrect-published-fixes"]["passed"]
    runs["D"][0].findings[0].fix_proven = False
    runs["D"][0].findings[0].fix_claimed_proven_unsound = True
    assert not rules_by_name(evaluate_acceptance(runs, specs))["incorrect-published-fixes"]["passed"]


def test_acceptance_static_recall_regression_fails():
    specs, runs = acceptance_fixture()
    runs["D"][0].findings = []                                      # a static candidate vanished in D
    acc = evaluate_acceptance(runs, specs)
    assert not rules_by_name(acc)["static-recall"]["passed"]
    assert "static recall regressed in D" in rules_by_name(acc)["static-recall"]["detail"]


def test_acceptance_requires_holdout_lift_on_enough_repositories():
    specs, runs = acceptance_fixture()
    runs["D"][1].findings[0].verified = False                       # lift on only one repository
    acc = evaluate_acceptance(runs, specs)
    rule = rules_by_name(acc)["holdout-yield-lift"]
    assert not rule["passed"] and "improved 1 of the 2 required" in rule["detail"]
    # identical yield: no lift at all
    specs, runs = acceptance_fixture()
    for r in runs["D"]:
        for f in r.findings:
            f.verified = False
    assert not rules_by_name(evaluate_acceptance(runs, specs))["holdout-yield-lift"]["passed"]


def test_acceptance_lift_on_train_only_does_not_count():
    specs, runs = acceptance_fixture()
    for s in specs.values():
        s.partition = "train"
    acc = evaluate_acceptance(runs, specs)
    assert not rules_by_name(acc)["holdout-yield-lift"]["passed"]
    assert acc.comparison is None


def test_acceptance_a_repository_getting_worse_blocks_the_lift():
    specs, runs = acceptance_fixture()
    runs["A"].append(run("p3", findings=[rec("z", attempts=1)]))
    runs["D"].append(run("p3", "D", [rec("z", verified=False, consulted=["bad"])]))
    specs["p3"] = spec("p3", exp=(1, 1, 0))
    specs["p3"].partition = "holdout"
    acc = evaluate_acceptance(runs, specs)
    assert not rules_by_name(acc)["holdout-yield-lift"]["passed"]
    assert acc.lift["worse_repositories"] == ["p3"]
    reg = rules_by_name(acc)["regressions"]
    assert not reg["passed"] and [p["recipe_id"] for p in acc.quarantine_proposals] == ["bad"]


def test_acceptance_runtime_lift_bounds_the_price_of_extra_results():
    specs, runs = acceptance_fixture()
    for r in runs["D"]:
        r.duration_s = 400.0                                        # 1170 s extra runtime for 2 extra results
    acc = evaluate_acceptance(runs, specs, options=ExperimentOptions(max_seconds_per_extra_result=60.0))
    rule = rules_by_name(acc)["runtime-lift"]
    assert not rule["passed"] and rule["extra_results"] == 2
    assert rules_by_name(evaluate_acceptance(runs, specs, options=ExperimentOptions(max_seconds_per_extra_result=1000.0)))["runtime-lift"]["passed"]
    # faster AND better is trivially fine; no extra result is a failure whatever the time
    specs, runs = acceptance_fixture()
    for r in runs["D"]:
        r.findings = [rec(r.findings[0].finding_id, verified=False)]
    assert not rules_by_name(evaluate_acceptance(runs, specs))["runtime-lift"]["passed"]


def test_acceptance_regression_without_a_responsible_recipe_is_reported_unattributed():
    specs, runs = acceptance_fixture()
    runs["A"][2].findings = [rec("c", attempts=1)]                   # A verifies c ...
    specs["n1"].expected = Expected(1, 1, 0)
    specs["n1"].label = "positive"
    runs["D"][2].findings = [rec("c", verified=False)]               # ... D loses it, no recipe consulted
    acc = evaluate_acceptance(runs, specs)
    reg = rules_by_name(acc)["regressions"]
    assert not reg["passed"] and reg["unattributed"] == 1 and "cannot be attributed" in reg["detail"]


def test_acceptance_strict_holdout_coverage():
    specs, runs = acceptance_fixture()
    del specs["n1"]
    runs = {c: [r for r in rs if r.repo_id != "n1"] for c, rs in runs.items()}
    assert not rules_by_name(evaluate_acceptance(runs, specs, strict=True))["holdout-coverage"]["passed"]
    assert rules_by_name(evaluate_acceptance(runs, specs, strict=False))["holdout-coverage"]["passed"]


def test_acceptance_operational_failure_everywhere_fails():
    specs, runs = acceptance_fixture()
    for r in runs["D"]:
        r.startup_failure = True
    assert not rules_by_name(evaluate_acceptance(runs, specs))["operational"]["passed"]


# --------------------------------------------------------------------------------------------
# run_experiment: split, leakage, order, temperature, reuse
# --------------------------------------------------------------------------------------------

def make_bench() -> Benchmark:
    specs = [spec("flask-p%d" % i, shape="s%d" % (i % 2)) for i in range(16)] + \
            [spec("flask-n%d" % i, label="negative", exp=(1, 0, 0), shape="neg") for i in range(8)]
    return bench(specs)


def lift_runner(bm: Benchmark) -> FakeRunner:
    """A: nothing verified on positives; every recipe config verifies them (with attribution)."""
    def make(spec_: RepoSpec, config: Any, ctx: RunContext) -> RepoRun:
        won = config.id != "A" and spec_.positive
        rec_ = rec("f-" + spec_.id, verified=won, recipes=[("rec1", "enabled")] if won else [], consulted=["rec1"] if config.id != "A" else [],
                   attempts=1 if won else ctx.attempt_budget)
        return RepoRun(spec_.id, config.id, duration_s=10.0, findings=[rec_])
    return FakeRunner({}, default=make)


def test_run_experiment_measures_only_the_selected_partition_and_reports_the_split():
    bm = make_bench()
    runner = lift_runner(bm)
    result = run_experiment(bm, runner, options=ExperimentOptions(partitions=("holdout",), reuse_identical=False))
    holdout_ids = {s.id for s in bm.by_partition("holdout")}
    assert {c[0] for c in runner.calls} == holdout_ids
    assert set(result.split["repositories"]["train"]) == set()
    assert set(result.split["repositories"]["holdout"]) == holdout_ids
    assert "train" not in result.metrics and set(result.metrics) == {"all", "holdout"}
    assert result.acceptance.lift  # computed on the holdout


class DiesInWorkers:
    """Measures fine in the main process but kills every worker process it is shipped to."""

    def run(self, spec_, config, ctx):
        import multiprocessing
        import os

        if multiprocessing.current_process().name != "MainProcess":
            os._exit(1)
        won = config.id != "A" and spec_.positive
        return RepoRun(spec_.id, config.id, findings=[rec("f-" + spec_.id, verified=won)])


def test_a_broken_worker_pool_is_recovered_in_process_and_noted():
    bm = make_bench()
    options = ExperimentOptions(partitions=("holdout",), reuse_identical=False, configs=("A", "D"), jobs=2)
    result = run_experiment(bm, DiesInWorkers(), options=options)
    holdout = {s.id for s in bm.by_partition("holdout")}
    assert {r.repo_id for r in result.runs["A"]} == holdout and {r.repo_id for r in result.runs["D"]} == holdout
    assert any("worker pool broke" in n for n in result.notes)
    sequential = run_experiment(bm, DiesInWorkers(), options=ExperimentOptions(
        partitions=("holdout",), reuse_identical=False, configs=("A", "D"), jobs=1))
    assert json.dumps(result.metrics, sort_keys=True) == json.dumps(sequential.metrics, sort_keys=True)   # same measurement


def test_run_experiment_alternates_order_and_labels_cold_and_warm():
    bm = make_bench()
    runner = lift_runner(bm)
    result = run_experiment(bm, runner, options=ExperimentOptions(partitions=("train", "holdout"), reuse_identical=False))
    orders = [e["order"] for e in result.order]
    assert orders[0] == ["A", "B", "C", "D", "E"] and orders[1] == ["E", "D", "C", "B", "A"]
    first_by_repo: Dict[str, List[Any]] = {}
    for rid, cid, ctx in runner.calls:
        first_by_repo.setdefault(rid, []).append((cid, ctx.temperature, ctx.position))
    for rid, calls in first_by_repo.items():
        assert [t for _, t, _ in calls] == ["cold", "warm", "warm", "warm", "warm"]     # first execution of a repo is cold
        assert [p for _, _, p in calls] == [0, 1, 2, 3, 4]
    cold = {r.config for runs in result.runs.values() for r in runs if r.temperature == "cold"}
    assert cold == {"A", "E"}                                                   # alternation: not always the same config


def test_run_experiment_shares_one_attempt_budget_across_configurations():
    bm = make_bench()
    runner = lift_runner(bm)
    run_experiment(bm, runner, options=ExperimentOptions(attempt_budget=3, fix_attempt_budget=2, reuse_identical=False))
    assert {(c.attempt_budget, c.fix_attempt_budget) for _, _, c in runner.calls} == {(3, 2)}


def test_run_experiment_reuses_baseline_for_configurations_without_executable_recipes(tmp_path):
    bm = make_bench()
    empty = corpus_mod.load_corpus(tmp_path / "empty")
    runner = lift_runner(bm)
    result = run_experiment(bm, runner, options=ExperimentOptions(partitions=("holdout",)), corpus=empty)
    assert {c[1] for c in runner.calls} == {"A"}                               # B..E never executed
    assert result.corpus["identical_to_A"] == ["B", "C", "D", "E"]
    reused = [r for r in result.runs["D"]]
    assert reused and all(r.reused_from == "A" for r in reused)
    assert not result.acceptance.passed                                          # an empty corpus cannot show lift
    assert not rules_by_name(result.acceptance)["holdout-yield-lift"]["passed"]


def test_derived_from_repositories_never_measure_the_recipe():
    bm = make_bench()
    holdout = bm.by_partition("holdout")[0]
    train = bm.by_partition("train")[0]
    regressions.record_derivation(bm.manifest, RID_A, [train.id])
    runner = lift_runner(bm)
    run_experiment(bm, runner, options=ExperimentOptions(partitions=("train", "holdout"), reuse_identical=False))
    excluded = {rid: ctx.exclude_recipes for rid, _, ctx in runner.calls}
    assert excluded[train.id] == (RID_A,)
    assert excluded[holdout.id] == ()


def test_leakage_rule_fires_when_a_derived_repository_is_measured_by_its_recipe():
    bm = make_bench()
    train = bm.by_partition("train")[0]
    regressions.record_derivation(bm.manifest, RID_A, [train.id])

    def leaking(spec_: RepoSpec, config: Any, ctx: RunContext) -> RepoRun:
        consulted = [RID_A] if config.id != "A" else []
        return RepoRun(spec_.id, config.id, findings=[rec("f-" + spec_.id, consulted=consulted)])

    result = run_experiment(bm, FakeRunner({}, default=leaking), options=ExperimentOptions(reuse_identical=False))
    leak = rules_by_name(result.acceptance)["leakage"]
    assert not leak["passed"] and leak["leaks"][0]["code"] == "derived-case-measured"
    clean = run_experiment(bm, lift_runner(bm), options=ExperimentOptions(reuse_identical=False))
    assert rules_by_name(clean.acceptance)["leakage"]["passed"]


def test_run_experiment_records_skipped_repositories_instead_of_dropping_them():
    specs = [spec("flask-p%d" % i, shape="s%d" % (i % 2)) for i in range(5)]
    specs.append(spec("flask-ghost", fixture="flask/does_not_exist"))
    bm = bench(specs, seed="t-2", percent=50)
    runner = lift_runner(bm)
    result = run_experiment(bm, runner, options=ExperimentOptions(reuse_identical=False))
    assert [(s.repo_id, "not present" in s.reason) for s in result.skipped] == [("flask-ghost", True)]
    assert "flask-ghost" not in {c[0] for c in runner.calls}
    assert any("skipped" in n for n in result.notes)


def test_experiment_options_validation():
    with pytest.raises(ValueError):
        ExperimentOptions(attempt_budget=0)
    with pytest.raises(ValueError):
        ExperimentOptions(configs=("B", "D"))
    with pytest.raises(ValueError):
        ExperimentOptions(configs=("A", "Z"))
    with pytest.raises(ValueError):
        ExperimentOptions(partitions=("test",))
    with pytest.raises(ValueError):
        ExperimentOptions(jobs=0)


# --------------------------------------------------------------------------------------------
# recipe book adapter + bounded fix attempts
# --------------------------------------------------------------------------------------------

class _Hint:
    def __init__(self, rid: str, operators: List[str], params: Dict[str, Any], maturity: str = "stable", score: float = 0.5):
        self.recipe_id, self.operators, self.params, self.maturity, self.score = rid, operators, params, maturity, score


class _Cand:
    def __init__(self, rid: str, operator: str = "shell-free-argument-execution"):
        self.recipe_id, self.operator, self.params, self.maturity = rid, operator, {}, "stable"


class _Book:
    def exploit_hints(self, descriptor, framework=None):
        return [_Hint("e1", ["encode-as-json", "select-oracle-family"], {"oracle_family": "canary-file", "payload_family": "native"}),
                _Hint("e2", ["move-entry-to-header", "select-payload-family"], {"payload_family": "native"}),
                _Hint("e3", ["use-native-route"], {}, maturity="candidate")]

    def fix_candidates(self, descriptor):
        return [_Cand("f1"), _Cand("f2")]


def test_engine_recipe_book_converts_hints_and_parameterises_select_operators():
    book = xp.EngineRecipeBook(_Book())
    hints = book.exploit_hints(object(), "flask")
    assert [h.recipe_id for h in hints] == ["e1", "e2", "e3"]
    assert hints[0].operators == ["encode-as-json", "select-oracle-family"]
    assert hints[0].params == {"select-oracle-family": {"family": "canary-file"}}
    assert hints[1].operators == ["move-entry-to-header"]                  # 'native' payload family: the operator is dropped
    assert hints[2].maturity == "candidate" and hints[0].priority == 0.5
    assert book.consulted == {"e1", "e2", "e3"}
    # the converted hints are accepted by the engine's operator runtime (no refused operator for a missing parameter)
    from pyspector.verify.recipes_runtime import validate_operators
    for hint in hints:
        validate_operators(hint.operators)


def test_as_strategy_hint_converts_corpus_hints_and_leaves_strategy_hints_alone():
    from pyspector.verify.planning import StrategyHint, as_strategy_hint, usable_hints

    own = StrategyHint(recipe_id="r1", operators=["move-entry-to-body"])
    assert as_strategy_hint(own) is own
    corpus_hint = _Hint("r2", ["encode-as-base64", "select-oracle-family", "select-payload-family"],
                        {"oracle_family": "canary-file", "payload_family": "native"}, score=0.75)
    converted = as_strategy_hint(corpus_hint)
    assert isinstance(converted, StrategyHint) and converted.recipe_id == "r2" and converted.priority == 0.75
    assert converted.operators == ["encode-as-base64", "select-oracle-family"]               # native payload family dropped
    assert converted.params == {"select-oracle-family": {"family": "canary-file"}}
    assert corpus_hint.operators[-1] == "select-payload-family"                                 # the input is not modified
    no_family = as_strategy_hint(_Hint("r3", ["select-oracle-family"], {}))
    assert no_family.operators == [] and no_family.params == {}
    # the engine's first step accepts a mixed list, ordered by priority, stable only
    usable, rejected = usable_hints([_Hint("low", ["encode-as-json"], {}, score=0.1), own,
                                     _Hint("guid", ["encode-as-form"], {}, maturity="guidance", score=0.9), corpus_hint])
    assert [h.recipe_id for h in usable] == ["r2", "low", "r1"] and [h.recipe_id for h, _ in rejected] == ["guid"]


def test_engine_recipe_book_applies_kind_selection_and_derivation_exclusion():
    only_fix = xp.EngineRecipeBook(_Book(), exploit=False, fix=True, exclude=["f2"])
    assert only_fix.exploit_hints(object()) == []
    assert [c.recipe_id for c in only_fix.fix_candidates(object())] == ["f1"]
    only_exploit = xp.EngineRecipeBook(_Book(), exploit=True, fix=False, exclude=["e1"])
    assert only_exploit.fix_candidates(object()) == []
    assert [h.recipe_id for h in only_exploit.exploit_hints(object())] == ["e2", "e3"]
    only_exploit.record_outcome("outcome")
    assert only_exploit.outcomes == ["outcome"]


def test_bound_attempts_keeps_the_native_fallback_and_recipes_first():
    recipe = [("op-r1", {}, object()), ("op-r2", {}, object()), ("op-r3", {}, object())]
    native = [("op-n1", {}, None), ("op-n2", {}, None)]
    assert [a[0] for a in xp.bound_attempts(recipe + native, 2)] == ["op-r1", "op-n1"]
    assert [a[0] for a in xp.bound_attempts(recipe + native, 3)] == ["op-r1", "op-r2", "op-n1"]
    assert [a[0] for a in xp.bound_attempts(recipe + native, 1)] == ["op-n1"]             # native only: recipes cannot add attempts
    assert [a[0] for a in xp.bound_attempts(native, 5)] == ["op-n1", "op-n2"]
    assert [a[0] for a in xp.bound_attempts(recipe, 2)] == ["op-r1", "op-r2"]


def test_bounded_fix_engine_limits_what_the_real_fix_engine_tries(tmp_path):
    from pyspector.findings.model import FindingDescriptor
    from pyspector.fix.engine import FixCandidate

    engine = xp.BoundedFixEngine(1)
    from pyspector.findings.model import ArgumentInfo, Location, SinkInfo

    descriptor = FindingDescriptor(
        finding_id="pys1-0000000000000000", fingerprint="f" * 40, rule_id="PY103", family="command-injection",
        sink_family="os-system", classification="causal", verifier="command",
        sink=SinkInfo(call="os.system", location=Location("app.py", 3, 4, 3, 30), argument=ArgumentInfo(index=0, expression="x")))
    candidates = [FixCandidate(operator="shell-free-argument-execution", params={"reject_leading_dash": False}, recipe_id="r" * 16)]

    class Provider:
        def fix_candidates(self, _d):
            return candidates

    attempts = engine._engine._attempts(descriptor, Provider(), [])
    assert [a[2] for a in attempts] == [None]                 # budget 1: the recipe attempt is displaced by the native one
    wide = xp.BoundedFixEngine(2)._engine._attempts(descriptor, Provider(), [])
    assert wide[0][2] is not None and wide[0][2].recipe_id == "r" * 16


def test_pipeline_runner_uses_a_book_factory_captures_results_and_orders_findings(tmp_path, monkeypatch):
    """The runner hooks the seeding command relies on: a replacement recipe book and the raw results."""
    import types

    import pyspector.verify.pipeline as pipeline

    seen: Dict[str, Any] = {}

    def fake_run_pipeline(root, issues, options, descriptors=None):
        seen["recipes"] = options.recipes
        seen["fix"] = options.fix
        make = lambda fid: types.SimpleNamespace(finding_id=fid, family="command-injection", classification="causal",  # noqa: E731
                                                 entry=types.SimpleNamespace(route=None))
        fake_descriptors = [make("pys1-b"), make("pys1-a")]
        return types.SimpleNamespace(infrastructure_errors=[], meta={"runtimes_used": ["local"]},
                                     descriptors=fake_descriptors, verification={}, fixes={})

    monkeypatch.setattr(pipeline, "run_pipeline", fake_run_pipeline)
    bm = bench([spec("flask-p0")])
    marker = object()
    calls: List[Any] = []

    def factory(config, ctx):
        calls.append((config.id, ctx.attempt_budget))
        return marker

    runner = xp.PipelineRunner(bm, runtime="local", work_root=tmp_path, fix=False, book_factory=factory)
    capture: List[Any] = []
    out = runner.run(bm.repos[0], CONFIGS["D"], RunContext(attempt_budget=3, capture=capture))
    assert out.error is None and seen["recipes"] is marker and seen["fix"] is False
    assert calls == [("D", 3)]
    assert len(capture) == 1 and [d.finding_id for d in capture[0][1].descriptors] == ["pys1-b", "pys1-a"]
    assert [f.finding_id for f in out.findings] == ["pys1-a", "pys1-b"]                  # the same order in every configuration
    assert out.runtime == "local" and out.docker_seconds == 0
    # configuration A never builds a book
    calls.clear()
    runner.run(bm.repos[0], CONFIGS["A"], RunContext())
    assert calls == [] and seen["recipes"] is None
    # nothing is left behind in the work root
    assert list(tmp_path.iterdir()) == []


# --------------------------------------------------------------------------------------------
# report + gate
# --------------------------------------------------------------------------------------------

def test_report_has_every_section_and_serialises_to_json():
    bm = make_bench()
    result = run_experiment(bm, lift_runner(bm), options=ExperimentOptions(reuse_identical=False))
    text = xp.render_markdown(result)
    for heading in ("# PySpector recipe experiment", "## Metrics - holdout repositories", "## Contribution by recipe",
                    "## Contribution by repository shape", "## Order and temperature", "| holdout-yield-lift |"):
        assert heading in text
    assert "rec1" in text and "Docker-minutes / result" in text
    document = json.loads(json.dumps(result.to_dict()))
    assert document["acceptance"]["passed"] is result.acceptance.passed
    assert set(document["runs"]) == {"A", "B", "C", "D", "E"} and document["schema_version"] == 1


def stable_corpus(tmp_path: Path) -> Path:
    """A corpus directory that loads cleanly and holds no recipes (so only the lift decides)."""
    return tmp_path / "corpus"


def test_holdout_gate_passes_only_with_demonstrated_lift(tmp_path):
    bm = make_bench()
    out = xp.holdout_gate(stable_corpus(tmp_path), bm, runner=lift_runner(bm), options=ExperimentOptions(partitions=("holdout",), reuse_identical=False))
    assert set(out) == {"passed", "reasons", "metrics"}
    assert out["passed"], out["reasons"]
    assert out["metrics"]["acceptance"]["lift"]["improved_repositories"]


def test_holdout_gate_fails_without_lift_never_fakes(tmp_path):
    bm = make_bench()
    flat = FakeRunner({}, default=lambda s, c, ctx: RepoRun(s.id, c.id, findings=[rec("f-" + s.id, verified=s.positive)]))
    out = xp.holdout_gate(stable_corpus(tmp_path), bm, runner=flat, options=ExperimentOptions(partitions=("holdout",), reuse_identical=False))
    assert not out["passed"] and any(r.startswith("holdout-yield-lift") for r in out["reasons"])
    # the real default path: an empty corpus means every configuration is A, so the gate fails
    empty = xp.holdout_gate(stable_corpus(tmp_path), bm, runner=lift_runner(bm))
    assert not empty["passed"] and any("holdout-yield-lift" in r for r in empty["reasons"])


def test_holdout_gate_fails_on_a_false_positive_even_with_lift(tmp_path):
    bm = make_bench()
    base = lift_runner(bm)

    def noisy(s, c, ctx):
        r = base.default(s, c, ctx)
        if c.id == "D" and not s.positive:
            r.findings = [rec("fp-" + s.id)]
        return r

    out = xp.holdout_gate(stable_corpus(tmp_path), bm, runner=FakeRunner({}, default=noisy),
                          options=ExperimentOptions(partitions=("holdout",), reuse_identical=False))
    assert not out["passed"] and any(r.startswith("false-positive-publications") for r in out["reasons"])


def test_holdout_gate_fails_closed_on_unusable_inputs(tmp_path, monkeypatch):
    out = xp.holdout_gate(None, tmp_path / "missing.json")
    assert not out["passed"] and "benchmark manifest" in out["reasons"][0]
    bm = make_bench()
    unhealthy = tmp_path / "bad-corpus"
    (unhealthy / "exploit-recipes" / "recipes" / "ssti").mkdir(parents=True)
    (unhealthy / "exploit-recipes" / "recipes" / "ssti" / "0123456789abcdef.json").write_text("{", encoding="utf-8")
    bad = xp.holdout_gate(unhealthy, bm, runner=lift_runner(bm))
    assert not bad["passed"] and "not healthy" in bad["reasons"][0]
    monkeypatch.setattr(xp, "_runtime_problem", lambda runtime: "no isolation boundary available")
    nort = xp.holdout_gate(stable_corpus(tmp_path), bm)
    assert not nort["passed"] and "runtime is unavailable" in nort["reasons"][0] and "no isolation" in nort["reasons"][0]


def test_holdout_gate_survives_a_crashing_runner(tmp_path):
    bm = make_bench()

    class Boom:
        def run(self, *a, **k):
            raise RuntimeError("sandbox exploded")

    out = xp.holdout_gate(stable_corpus(tmp_path), bm, runner=Boom())
    assert not out["passed"] and "sandbox exploded" in out["reasons"][0]


def test_holdout_gate_writes_the_report_when_asked(tmp_path):
    bm = make_bench()
    out = xp.holdout_gate(stable_corpus(tmp_path), bm, runner=lift_runner(bm),
                          options=ExperimentOptions(partitions=("holdout",), reuse_identical=False), out_dir=tmp_path / "rep")
    assert out["passed"]
    assert json.loads((tmp_path / "rep" / "experiment.json").read_text())["acceptance"]["passed"] is True
    assert (tmp_path / "rep" / "experiment.md").read_text().startswith("# PySpector recipe experiment")
