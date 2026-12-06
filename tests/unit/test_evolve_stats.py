import json

import pytest

from pyspector.evolve import operator_ids as ids
from pyspector.evolve import schema, stats
from pyspector.evolve.stats import OutcomeEvent
from test_evolve_samples import exploit_recipe, fix_recipe, mutate, passing_event


def ev(**kw):
    kw.setdefault("recipe_id", "r1")
    return OutcomeEvent(**kw)


def test_implication_chain_is_closed():
    e = ev(accelerated=True).normalized()
    assert e.oracle_verified and e.sink_reached and e.attempted and e.matched
    f = ev(kind="fix", fix_proven=True).normalized()
    assert f.fix_materialized and f.attempted and f.matched
    assert ev(timed_out=True).normalized().attempted
    d = ev(kind="detection", detected=True).normalized()
    assert d.matched and not d.attempted


def test_aggregate_counts_events_per_recipe():
    events = [
        ev(matched=True),
        ev(attempted=True),
        ev(sink_reached=True, duration_s=3.0, docker_minutes=0.5),
        ev(oracle_verified=True, accelerated=True, duration_s=1.0),
        ev(attempted=True, timed_out=True, rejected="proof", duration_s=10.0),
        ev(recipe_id="r2", attempted=True, rejected="precondition"),
    ]
    out = stats.aggregate(events)
    assert list(out) == ["r1", "r2"]
    s = out["r1"]
    assert (s.matched, s.attempted, s.sink_reached, s.oracle_verified, s.accelerated, s.timed_out) == (5, 4, 2, 1, 1, 1)
    assert s.duration_s == pytest.approx(14.0) and s.docker_minutes == pytest.approx(0.5)
    assert s.rejected == {"proof": 1}
    assert out["r2"].rejected == {"precondition": 1}


def test_persisted_shape_is_schema_valid_for_every_kind():
    events = [ev(oracle_verified=True, sink_reached=True, repository="a", repository_shape="s1", duration_s=1.5),
              ev(attempted=True, rejected="build"), ev(attempted=True, timed_out=True)]
    exploit = stats.aggregate(events)["r1"].to_dict()
    assert schema.validate(mutate(exploit_recipe(), stats=exploit)) == []
    fix_events = [ev(kind="fix", fix_proven=True), ev(kind="fix", attempted=True, rejected="benign-control"),
                  ev(kind="fix", fix_materialized=True)]
    fix = stats.aggregate(fix_events)["r1"].to_dict()
    assert "fix_proven" in fix and "oracle_verified" not in fix
    assert schema.validate(mutate(fix_recipe(), stats=fix)) == []
    assert fix["fix_materialized"] == 2 and fix["fix_proven"] == 1 and fix["attempted"] == 3


def test_reviewed_false_positive_never_increments_positive_counters():
    fp = ev(sink_reached=True, oracle_verified=True, accelerated=True, reviewed_false_positive=True, duration_s=4.0)
    s = stats.aggregate([fp])["r1"]
    assert (s.sink_reached, s.oracle_verified, s.accelerated) == (0, 0, 0)
    assert s.attempted == 1 and s.matched == 1 and s.duration_s == pytest.approx(4.0)   # cost still recorded
    assert s.false_matches == 1 and s.reviewed_false_positives == 1
    fix = ev(kind="fix", fix_proven=True, fix_materialized=True, reviewed_false_positive=True)
    f = stats.aggregate([fix])["r1"]
    assert f.fix_proven == 0 and f.fix_materialized == 0 and f.false_matches == 1
    det = ev(kind="detection", detected=True, reviewed_false_positive=True)
    assert stats.aggregate([det])["r1"].detected == 0


def test_reviewed_false_positive_without_success_claim_is_not_a_false_match():
    s = stats.aggregate([ev(attempted=True, rejected="proof", reviewed_false_positive=True)])["r1"]
    assert s.false_matches == 0 and s.attempted == 1


def test_fp_events_never_pass():
    assert not ev(sink_reached=True, oracle_verified=True, reviewed_false_positive=True).passed()
    assert ev(sink_reached=True, oracle_verified=True).passed()
    assert not ev(sink_reached=True).passed()
    assert not ev(kind="fix", fix_proven=True, benign_preserved_failed=True).passed()
    assert ev(kind="detection", detected=True).passed()
    assert ev(kind="fix", fix_proven=True).passed("fix")
    assert not ev(kind="fix", fix_proven=True).passed("exploit")


def test_regressions_and_explicit_false_matches_counted():
    s = stats.aggregate([ev(regression=True), ev(unsafe=True), ev(benign_regression=True), ev(false_match=True),
                         ev(kind="fix", fix_proven=True, benign_preserved_failed=True)])["r1"]
    assert s.regressions == 4 and s.false_matches == 1


def test_independent_shapes_counts_distinct_repositories_and_shapes():
    def p(repo, shape, **kw):
        return ev(sink_reached=True, oracle_verified=True, repository=repo, repository_shape=shape, **kw)

    assert stats.independent_shape_count([]) == 0
    # repeated runs of one repository
    assert stats.independent_shape_count([p("a", "s1"), p("a", "s1"), p("A", "s1")]) == 1
    # one repository, two shapes
    assert stats.independent_shape_count([p("a", "s1"), p("a", "s2")]) == 1
    # two repositories, one shape
    assert stats.independent_shape_count([p("a", "s1"), p("b", "s1")]) == 1
    # two repositories, two shapes
    assert stats.independent_shape_count([p("a", "s1"), p("b", "s2")]) == 2
    # maximum matching, not greedy: a={s1,s2}, b={s1}  -> 2
    assert stats.independent_shape_count([p("a", "s1"), p("a", "s2"), p("b", "s1")]) == 2
    assert stats.independent_shape_count([p("a", "s1"), p("b", "s2"), p("c", "s3"), p("c", "s1")]) == 3
    # failures, false positives and unlabeled repositories are ignored
    assert stats.independent_shape_count([p("a", "s1"), ev(attempted=True, repository="b", repository_shape="s2"),
                                          p("c", "s3", reviewed_false_positive=True), p(None, "s9"), p("d", None)]) == 1


def test_collapse_joins_progress_events_of_one_proof():
    base = dict(run_id="run1", finding_id="f1", repository="a", repository_shape="s")
    parts = [ev(matched=True, **base), ev(attempted=True, **base), ev(sink_reached=True, duration_s=2.0, **base),
             ev(oracle_verified=True, duration_s=5.0, **base)]
    merged = stats.collapse_events(parts)
    assert len(merged) == 1 and merged[0].oracle_verified and merged[0].duration_s == 5.0
    other = ev(oracle_verified=True, sink_reached=True, run_id="run2", finding_id="f2", repository="a", repository_shape="s")
    assert len(stats.collapse_events(parts + [other])) == 2
    # un-correlated events stay separate: sink_reached and oracle_verified from different findings must not combine
    assert len(stats.collapse_events([ev(sink_reached=True), ev(oracle_verified=True)])) == 2
    two = stats.collapse_events([ev(matched=True, finding_id="a"), ev(attempted=True, finding_id="b")])
    assert len(two) == 2 and sum(e.attempted for e in two) == 1


def test_aggregate_by_applicability_signature():
    a1 = {"class": "command-injection", "sink_family": "os-system", "source_kind": "http"}
    a2 = {"class": "ssrf", "sink_family": "requests-get"}
    events = [ev(attempted=True, applicability=a1), ev(oracle_verified=True, applicability=a1), ev(attempted=True, applicability=a2), ev(attempted=True)]
    out = stats.aggregate_by_applicability(events)
    assert sorted(out) == ["command-injection|os-system|http|*|*|*", "ssrf|requests-get|*|*|*|*"]
    assert out["command-injection|os-system|http|*|*|*"].attempted == 2
    assert stats.applicability_signature(None) == "*|*|*|*|*|*"


def test_from_dict_accepts_jsspector_style_events_and_cleans_input():
    e = OutcomeEvent.from_dict({"recipe_id": "x", "recipe_event": "oracle_verified", "recipe_kind": "exploit", "duration_ms": 1500,
                                "rejected": "mystery", "label": "weird", "partition": "x", "applicability": {"class": "ssrf", "n": None}})
    assert e.oracle_verified and e.duration_s == 1.5 and e.rejected is None and e.label is None and e.partition is None
    assert e.applicability == {"class": "ssrf"}
    assert OutcomeEvent.from_dict({"recipe_id": "x", "oracle_verified": "yes"}).oracle_verified is False   # only real booleans
    assert OutcomeEvent.from_dict({"recipe_id": "x", "duration_s": "bad"}).duration_s == 0.0


def test_as_events_type_checks():
    with pytest.raises(TypeError):
        stats.as_events([3])


def test_merge_and_max_stats():
    prior = {"attempted": 5, "sink_reached": 3, "oracle_verified": 2, "independent_shapes": 2, "duration_s": 10.0,
             "matched": 5, "timed_out": 0, "regressions": 0, "false_matches": 0, "rejected": {"proof": 1}}
    new = stats.aggregate([ev(oracle_verified=True, sink_reached=True, repository="a", repository_shape="s", duration_s=2.0),
                           ev(attempted=True, rejected="proof")])["r1"]
    merged = stats.merge_stats(prior, new)
    assert merged["attempted"] == 7 and merged["oracle_verified"] == 3 and merged["independent_shapes"] == 2
    assert merged["duration_s"] == pytest.approx(12.0) and merged["rejected"] == {"proof": 2}
    idem = stats.max_stats(prior, new)
    assert idem["attempted"] == 5 and idem["oracle_verified"] == 2 and idem["rejected"] == {"proof": 1}
    assert stats.max_stats(idem, new) == idem      # idempotent
    assert schema.validate(mutate(exploit_recipe(), stats=merged)) == []
    assert schema.validate(mutate(exploit_recipe(), stats=idem)) == []


def test_smoothed_rate_and_utility_are_deterministic_and_not_dominated_by_tiny_samples():
    lucky = stats.RecipeStats(kind="exploit", attempted=1, oracle_verified=1, duration_s=5.0)
    solid = stats.RecipeStats(kind="exploit", attempted=50, oracle_verified=45, duration_s=250.0)
    assert stats.smoothed_success_rate(lucky) == pytest.approx(2 / 3)
    assert stats.smoothed_success_rate(solid) > stats.smoothed_success_rate(lucky)
    assert stats.smoothed_success_rate(None) == 0.5
    assert stats.expected_cost_s(None) == stats.DEFAULT_COST_S
    assert stats.expected_utility(solid) == stats.expected_utility(solid)
    assert stats.expected_utility(solid, confidence=0.5) == pytest.approx(stats.expected_utility(solid) / 2)
    assert stats.expected_utility(solid, confidence=7) == stats.expected_utility(solid)


def test_stats_store_persists_private_events_as_jsonl(tmp_path):
    path = tmp_path / "events.jsonl"
    store = stats.StatsStore(path)
    store.record(ev(oracle_verified=True, repository="acme-private", repository_shape="s"))
    store.record({"recipe_id": "r1", "attempted": True})
    again = stats.StatsStore(path)
    assert len(again.events) == 2
    assert again.aggregate()["r1"].oracle_verified == 1
    lines = path.read_text().splitlines()
    assert len(lines) == 2 and all(json.loads(l)["recipe_id"] == "r1" for l in lines)
    path.write_text(path.read_text() + "garbage\n\n")
    assert len(stats.StatsStore(path).events) == 2          # corrupt lines are skipped


def test_rejection_reasons_vocabulary_is_closed():
    assert "proof" in ids.REJECTION_REASONS
    s = stats.aggregate([ev(rejected="precondition"), ev(rejected="not-a-reason")])["r1"]
    assert s.rejected == {"precondition": 1}


def test_passing_event_helper_produces_passes_for_each_kind():
    for factory in (exploit_recipe, fix_recipe):
        r = factory()
        assert passing_event(r, "a", "s").passed(r["kind"])
