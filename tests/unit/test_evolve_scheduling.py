"""Data-guided scheduling: deterministic utility ranking, cold start, diversity guard, native fallback, budgets."""
import pytest

from pyspector.evolve import matching, scheduling as sch, stats as stats_mod
from pyspector.evolve.stats import RecipeStats
from test_evolve_samples import descriptor, exploit_recipe, fix_recipe, mutate


def recipe(op="move-entry-to-query", **app):
    base = exploit_recipe()["applicability"]
    base = dict(base, **app)
    return exploit_recipe(operators=["use-native-route", op, "select-oracle-family"], applicability=base)


def tried(attempted, verified, duration):
    return RecipeStats(kind="exploit", attempted=attempted, sink_reached=verified, oracle_verified=verified,
                       duration_s=duration)


def test_native_plan_is_always_last_and_budget_limits_only_recipes():
    rs = [recipe("move-entry-to-query"), recipe("move-entry-to-body"), recipe("encode-as-json")]
    plan = sch.rank_recipes(rs, {}, budget=2)
    assert len(plan.recipes) == 2 and plan.items[-1].recipe_id == sch.NATIVE_ID == plan.native.recipe_id
    assert plan.native.reason == "native-fallback" and len(plan.dropped) == 1
    empty = sch.rank_recipes([], {}, budget=5)
    assert empty.ids() == [sch.NATIVE_ID]
    zero = sch.rank_recipes(rs, {}, budget=0)
    assert zero.ids() == [sch.NATIVE_ID] and len(zero.dropped) == 3
    assert sch.rank_recipes(rs, {}, budget=-3).ids() == [sch.NATIVE_ID]


def test_ordering_follows_expected_utility_and_is_deterministic():
    a, b, c = recipe("move-entry-to-query"), recipe("move-entry-to-body"), recipe("encode-as-json")
    stats = {a["id"]: tried(10, 9, 100.0),       # 9/10 successes, 10 s each
             b["id"]: tried(10, 9, 5000.0),      # same rate, 500 s each: slower
             c["id"]: tried(10, 1, 100.0)}       # fast but rarely works
    plan = sch.rank_recipes([c, b, a], stats, budget=3)
    assert [i.recipe_id for i in plan.recipes] == [a["id"], c["id"], b["id"]]
    again = sch.rank_recipes([a, b, c], stats, budget=3)
    assert plan.to_dict() == again.to_dict()
    for item in plan.recipes:
        rs = stats[item.recipe_id]
        assert item.utility == pytest.approx(stats_mod.expected_utility(rs, confidence=item.confidence))


def test_smoothing_stops_a_lucky_tiny_sample_from_dominating():
    proven = recipe("move-entry-to-query")
    lucky = recipe("move-entry-to-body")
    stats = {proven["id"]: tried(200, 180, 2000.0), lucky["id"]: tried(1, 1, 10.0)}
    plan = sch.rank_recipes([lucky, proven], stats, budget=2)
    rate = {i.recipe_id: i.success_rate for i in plan.recipes}
    assert rate[lucky["id"]] == pytest.approx(2 / 3)
    assert rate[lucky["id"]] < rate[proven["id"]]


def test_cold_start_uses_native_cost_prior_and_discount():
    cold = recipe("move-entry-to-query")
    plan = sch.rank_recipes([cold], None, budget=1, native_cost=60.0)
    item = plan.recipes[0]
    assert item.cold_start and item.cost_s == 60.0 and item.success_rate == 0.5
    assert item.utility == pytest.approx(0.5 * item.confidence / 60.0 * 0.8)
    # a proven recipe of equal confidence outranks an untried one
    proven = recipe("move-entry-to-body")
    stats = {proven["id"]: tried(10, 9, 600.0)}
    plan2 = sch.rank_recipes([cold, proven], stats, budget=2, native_cost=60.0)
    assert plan2.recipes[0].recipe_id == proven["id"]
    # stats dicts (persisted form) and attempted == 0 are cold too
    plan3 = sch.rank_recipes([cold], {cold["id"]: {"attempted": 0}}, budget=1, native_cost=60.0)
    assert plan3.recipes[0].cold_start


def test_diversity_guard_reserves_slots_for_rarer_precise_recipes():
    popular = [recipe(op, flow_shape="direct") for op in ("move-entry-to-query", "move-entry-to-body", "encode-as-json",
                                                          "encode-as-form")]
    rare = recipe("move-entry-to-header", entry_shape="header-field", source_kind="http-header", flow_shape="concat")
    stats = {p["id"]: tried(50, 49, 100.0) for p in popular}
    stats[rare["id"]] = tried(3, 2, 30.0)
    plan = sch.rank_recipes(popular + [rare], stats, budget=3)
    ids_ = [i.recipe_id for i in plan.recipes]
    assert rare["id"] in ids_                                  # a pure top-3 would be three popular recipes
    reason = {i.recipe_id: i.reason for i in plan.recipes}
    assert reason[rare["id"]] == "diversity-reserve"
    pure = sorted(popular + [rare], key=lambda r: (-sch.rank_recipes([r], stats, budget=1).recipes[0].utility, r["id"]))[:3]
    assert rare["id"] not in [r["id"] for r in pure]
    # with budget 1 the single slot is the best overall
    assert sch.rank_recipes(popular + [rare], stats, budget=1).recipes[0].recipe_id in {p["id"] for p in popular}


def test_generic_recipe_cannot_crowd_out_a_specific_one():
    generic = recipe("move-entry-to-query", entry_shape=None, flow_shape=None)
    specific = recipe("move-entry-to-body", flow_shape="direct")
    stats = {generic["id"]: tried(100, 100, 500.0), specific["id"]: tried(2, 1, 40.0)}
    assert sch.group_key(generic) != sch.group_key(specific)
    plan = sch.rank_recipes([generic, specific], stats, budget=2)
    assert {i.recipe_id for i in plan.recipes} == {generic["id"], specific["id"]}
    one = sch.rank_recipes([generic, specific], stats, budget=1, reserve_fraction=1.0)
    assert len(one.recipes) == 1


def test_confidence_from_match_results_and_specificity():
    facts = matching.facts_from_descriptor(descriptor(), framework="flask")
    precise = exploit_recipe()
    hits = matching.match_recipes([precise], facts)
    (recipe_, result), = hits
    conf = sch.applicability_confidence(recipe_, result)
    assert 0.4 < conf <= 1.0
    ambiguous = matching.match_recipes([precise], matching.facts_from_descriptor(descriptor(), framework="flask", target_count=2))[0][1]
    assert sch.applicability_confidence(precise, ambiguous) < conf
    assert sch.applicability_confidence(precise, 0.0) == 0.1 and sch.applicability_confidence(precise, 5) == 1.0
    low = sch.rank_recipes([(precise, 0.2)], None, budget=1).recipes[0]
    high = sch.rank_recipes([(precise, 1.0)], None, budget=1).recipes[0]
    assert low.utility < high.utility


def test_duplicates_and_junk_are_ignored():
    a = recipe()
    plan = sch.rank_recipes([a, a, {"no": "id"}, "junk"], {}, budget=5)
    assert plan.ids() == [a["id"], sch.NATIVE_ID]
    with pytest.raises(TypeError):
        sch.rank_recipes([a], {a["id"]: 5}, budget=1)


def test_allocate_attempts_sums_reserves_native_and_is_proportional():
    a, b, c = recipe("move-entry-to-query"), recipe("move-entry-to-body"), recipe("encode-as-json")
    stats = {a["id"]: tried(10, 9, 100.0), b["id"]: tried(10, 5, 100.0), c["id"]: tried(10, 1, 100.0)}
    plan = sch.rank_recipes([a, b, c], stats, budget=3)
    alloc = sch.allocate_attempts(plan, 12)
    assert sum(alloc.values()) == 12 and alloc[sch.NATIVE_ID] >= 1
    assert all(alloc[i.recipe_id] >= 1 for i in plan.recipes)
    assert alloc[a["id"]] >= alloc[b["id"]] >= alloc[c["id"]]
    assert sch.allocate_attempts(plan, 12) == alloc                                 # deterministic
    tiny = sch.allocate_attempts(plan, 2)
    assert sum(tiny.values()) == 2 and tiny[sch.NATIVE_ID] == 1                     # native keeps its reserve
    assert sum(sch.allocate_attempts(plan, 0).values()) == 0
    only_native = sch.allocate_attempts(sch.rank_recipes([], {}, budget=3), 4)
    assert only_native == {sch.NATIVE_ID: 4}
    bigger_reserve = sch.allocate_attempts(plan, 10, native_reserve=4)
    assert bigger_reserve[sch.NATIVE_ID] == 4 and sum(bigger_reserve.values()) == 10
    no_min = sch.allocate_attempts(plan, 9, min_per_recipe=0)
    assert sum(no_min.values()) == 9
