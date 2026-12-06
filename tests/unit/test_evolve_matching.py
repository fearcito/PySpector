import dataclasses

import pytest

from pyspector.evolve import matching, operator_ids as ids
from pyspector.findings.model import ArgumentInfo, AuthContext, EntryContext, InputSpec, RouteContext, SinkInfo, SourceInfo, Location
from test_evolve_samples import DROP, descriptor, exploit_recipe, fix_recipe, mutate


def facts(**over):
    return matching.facts_from_descriptor(descriptor(**over))


def app(recipe, **over):
    return mutate(recipe, applicability=dict(recipe["applicability"], **over))


def test_stage_order_is_the_documented_order():
    assert matching.STAGES == ("class", "family", "shape", "framework", "preconditions", "negative-constraints", "target")


def test_matching_recipe_passes_every_stage():
    r = exploit_recipe()
    res = matching.match_recipe(r, facts())
    assert res.matched and res.materializable and not res.ambiguous
    assert res.stages_passed == matching.STAGES and res.failed_stage is None and res.reason == "matched"


@pytest.mark.parametrize("over,stage,reason", [
    (dict(family="ssrf"), "class", "class-mismatch"),
    (dict(sink_family="subprocess-run"), "family", "sink-family-mismatch"),
    (dict(source=SourceInfo(expression="sys.argv[1]", kind="cli")), "family", "source-kind-mismatch"),
    (dict(request_encoding="json", source=SourceInfo(expression="x", kind="http-form")), "shape", "entry-shape-mismatch"),
    (dict(flow_shape="concat"), "shape", "flow-shape-mismatch"),
])
def test_each_stage_can_reject(over, stage, reason):
    res = matching.match_recipe(exploit_recipe(), facts(**over))
    if stage is None:
        assert res.matched
    else:
        assert not res.matched and res.failed_stage == stage and res.reason == reason
        assert res.stages_passed == matching.STAGES[: matching.STAGES.index(stage)]


def test_framework_stage_with_aliases():
    r = exploit_recipe()
    entry = EntryContext(framework="django", route=RouteContext(path="/ping", methods=["GET"]), authentication=AuthContext(required=False))
    res = matching.match_recipe(r, facts(entry=entry))
    assert res.failed_stage == "framework"
    # an explicit adapter-confirmed framework overrides the descriptor's
    f = matching.facts_from_descriptor(descriptor(entry=entry), framework="flask")
    assert matching.match_recipe(r, f).matched
    fa = app(exploit_recipe(), framework="fastapi")
    star = EntryContext(framework="starlette", route=RouteContext(path="/x"), authentication=AuthContext(required=False))
    assert matching.match_recipe(fa, facts(entry=star)).matched          # starlette -> fastapi
    wildcard = app(exploit_recipe(), framework=None)
    assert matching.match_recipe(wildcard, facts(entry=entry)).matched


def test_preconditions_are_evaluated_from_the_descriptor():
    base = exploit_recipe()
    for name, over, ok in (
        ("argument-is-directly-tainted", dict(flow_shape="direct"), True),
        ("source-is-request-driven", dict(), True),
        ("route-resolved", dict(), True),
        ("route-methods-known", dict(), True),
        ("authentication-not-required", dict(), True),
        ("handler-has-required-siblings", dict(), True),
        ("tainted-input-named", dict(), True),
        ("sink-argument-positional", dict(), True),
        ("sink-argument-keyword", dict(), False),
        ("sink-receiver-is-tainted", dict(), False),
        ("framework-detected", dict(), True),
        ("sink-call-resolved", dict(), True),
    ):
        r = mutate(base, preconditions=[name], negative_constraints=[])
        res = matching.match_recipe(r, facts(**over))
        assert res.matched == ok, name
        if not ok:
            assert res.failed_stage == "preconditions" and res.reason == "precondition-failed:%s" % name


def test_preconditions_fail_when_facts_are_missing():
    r = mutate(exploit_recipe(), preconditions=["route-resolved"], negative_constraints=[])
    no_route = EntryContext(framework="flask")
    assert not matching.match_recipe(r, facts(entry=no_route)).matched
    r2 = mutate(exploit_recipe(), preconditions=["authentication-not-required"], negative_constraints=[])
    unknown_auth = EntryContext(framework="flask", route=RouteContext(path="/x"), authentication=AuthContext(required=None))
    assert not matching.match_recipe(r2, facts(entry=unknown_auth)).matched       # unknown is not "not required"


def test_negative_constraints_exclude():
    base = app(exploit_recipe(), entry_shape=None, flow_shape=None, framework=None)
    def check(name, over, holds):
        r = mutate(base, preconditions=[], negative_constraints=[name])
        res = matching.match_recipe(r, facts(**over))
        assert res.matched != holds, name
        if holds:
            assert res.failed_stage == "negative-constraints" and res.reason == "negative-constraint-holds:%s" % name

    auth = EntryContext(framework="flask", route=RouteContext(path="/x"), authentication=AuthContext(required=True))
    check("authentication-required", dict(entry=auth), True)
    check("authentication-required", dict(), False)
    check("flow-is-wrapper-call", dict(flow_shape="wrapper-call"), True)
    check("flow-is-container-element", dict(flow_shape="container-element"), True)
    check("flow-shape-unknown", dict(flow_shape="unknown"), True)
    check("route-unresolved", dict(entry=EntryContext(framework="flask")), True)
    check("route-unresolved", dict(), False)
    check("framework-unknown", dict(entry=EntryContext(framework="bottle", route=RouteContext(path="/x"))), True)
    check("framework-unknown", dict(), False)


def test_negative_constraint_on_cli_or_env_sources():
    r = mutate(exploit_recipe(), applicability=dict(exploit_recipe()["applicability"], source_kind="env", entry_shape=None, flow_shape=None, framework=None),
               negative_constraints=["source-is-cli-or-env"])
    res = matching.match_recipe(r, facts(source=SourceInfo(expression="os.environ['X']", kind="env")))
    assert not res.matched and res.failed_stage == "negative-constraints"


def test_deferred_constraints_are_returned_not_assumed():
    r = fix_recipe()
    res = matching.match_recipe(r, facts())
    assert res.matched
    assert res.deferred_preconditions == ("constant-command-skeleton",)
    assert res.deferred_negative_constraints == ("argument-is-sanitized",)
    assert res.materializable


def test_ambiguous_target_matches_but_is_not_materialised():
    r = exploit_recipe()
    res = matching.match_recipe(r, matching.facts_from_descriptor(descriptor(), target_count=2))
    assert res.matched and res.ambiguous and not res.materializable and res.reason == "ambiguous-target"
    res0 = matching.match_recipe(r, matching.facts_from_descriptor(descriptor(), target_count=0))
    assert res0.matched and res0.ambiguous and not res0.materializable
    unresolved = descriptor(sink=SinkInfo(call="", location=Location("app.py", 3), argument=ArgumentInfo(index=0)))
    res2 = matching.match_recipe(r, matching.facts_from_descriptor(unresolved))
    assert res2.matched and not res2.materializable and res2.reason == "unresolved-target"


def test_sink_family_matching_is_normalised_equality_never_substring():
    assert matching.sink_family_equal("os-system", "OS_System")
    assert matching.sink_family_equal(" os system ", "os-system")
    for a, b in (("os-system", "os-system-popen"), ("system", "os-system"), ("os", "os-system"), ("os-system", "os"), ("", ""), (None, "x")):
        assert not matching.sink_family_equal(a, b), (a, b)
    r = exploit_recipe()
    for longer in ("os-system-popen", "subprocess", "os"):
        assert not matching.match_recipe(r, facts(sink_family=longer)).matched
    assert matching.match_recipe(app(r, sink_family="os-system"), facts(sink_family="OS_SYSTEM")).matched


def test_callee_equality_is_normalised_never_substring():
    assert matching.callee_equal("os.system", " os.system()")
    assert matching.callee_equal("await client.get", "client.get")
    assert not matching.callee_equal("system", "os.system")
    assert not matching.callee_equal("os.system", "os.system2")
    assert not matching.callee_equal("os.sys", "os.system")
    assert not matching.callee_equal("", "")


def test_http_source_kind_wildcard_and_exact_kinds():
    r = app(exploit_recipe(), source_kind="http-query")
    assert matching.match_recipe(r, facts()).matched
    assert not matching.match_recipe(r, facts(source=SourceInfo(expression="x", kind="http-form"), request_encoding="query")).matched
    wild = app(exploit_recipe(), source_kind="http", entry_shape=None)
    for kind in ids.HTTP_SOURCE_KIND_NAMES:
        assert matching.match_recipe(wild, facts(source=SourceInfo(expression="x", kind=kind))).matched, kind
    assert not matching.match_recipe(wild, facts(source=SourceInfo(expression="x", kind="cli"))).matched
    assert not matching.match_recipe(wild, facts(source=None)).matched


@pytest.mark.parametrize("kind,encoding,expected", [
    ("http-query", "query", "query-field"), ("http-form", "form", "form-field"), ("http-json", "json", "json-field"),
    ("http-header", "header", "header-field"), ("http-cookie", "cookie", "cookie-field"), ("http-path", "path", "path-field"),
    ("http-file", "multipart", "multipart-field"), ("http-body", "json", "json-body"), ("http-body", "body", "raw-body"),
    ("http-any", "form", "form-field"), ("http-any", "unknown", None), ("cli", "unknown", None), ("env", "query", None),
])
def test_entry_shape_derivation(kind, encoding, expected):
    d = descriptor(source=SourceInfo(expression="x", kind=kind), request_encoding=encoding)
    assert matching.entry_shape_of(d) == expected
    assert expected is None or expected in ids.ENTRY_SHAPES


def test_non_v2_and_malformed_recipes_never_match():
    v1 = {"schema_version": 1, "id": "b36bc982634e80e4", "class": "command-injection", "sink": "os-system", "source_kind": "http"}
    res = matching.match_recipe(v1, facts())
    assert not res.matched and res.failed_stage == "schema"
    res = matching.match_recipe({"schema_version": 2, "kind": "exploit", "id": "x"}, facts())
    assert not res.matched
    assert not matching.match_recipe(mutate(exploit_recipe(), preconditions=["made-up"], negative_constraints=[]), facts()).matched
    assert not matching.match_recipe(mutate(exploit_recipe(), negative_constraints=["made-up"]), facts()).matched


def test_match_recipes_orders_by_specificity_then_id():
    generic = mutate(exploit_recipe(), preconditions=[], negative_constraints=[], applicability={
        "class": "command-injection", "sink_family": "os-system", "source_kind": "http", "entry_shape": "query-field", "flow_shape": "direct"})
    specific = exploit_recipe()
    other_class = mutate(exploit_recipe(), applicability=dict(exploit_recipe()["applicability"], **{"class": "ssrf", "sink_family": "requests-get"}))
    hits = matching.match_recipes([generic, other_class, specific], facts())
    assert [h[0]["id"] for h in hits] == [specific["id"], generic["id"]]
    assert matching.specificity(specific) > matching.specificity(generic)
    # deterministic regardless of input order
    assert [h[0]["id"] for h in matching.match_recipes([specific, generic], facts())] == [specific["id"], generic["id"]]


def test_facts_from_descriptor_reads_flow_and_inputs():
    d = descriptor(required_inputs=[InputSpec(name="a", role="tainted"), InputSpec(name="b", role="sibling", required=True)])
    f = matching.facts_from_descriptor(d)
    assert f.family == "command-injection" and f.sink_family == "os-system" and f.source_kind == "http-query"
    assert f.entry_shape == "query-field" and f.flow_shape == "direct" and f.framework == "flask"
    assert f.sink_call == "os.system" and f.argument_index == 0 and f.route_resolved and f.route_methods_known
    assert f.auth_required is False and f.has_required_siblings and f.tainted_input_named and f.request_driven
    sparse = matching.facts_from_descriptor(descriptor(source=None, entry=EntryContext(), required_inputs=[], flow_shape="unknown"))
    assert sparse.source_kind == "unknown" and not sparse.request_driven and sparse.entry_shape is None
    assert not sparse.route_resolved and sparse.auth_required is None and not sparse.tainted_input_named


def test_every_descriptor_vocabulary_entry_has_an_evaluator_and_vice_versa():
    assert set(matching.PRECONDITION_EVALUATORS) == set(ids.DESCRIPTOR_PRECONDITIONS)
    assert set(matching.NEGATIVE_EVALUATORS) == set(ids.DESCRIPTOR_NEGATIVE_CONSTRAINTS)
    assert not set(ids.DESCRIPTOR_PRECONDITIONS) & set(ids.DEFERRED_PRECONDITIONS)
    assert not set(ids.DESCRIPTOR_NEGATIVE_CONSTRAINTS) & set(ids.DEFERRED_NEGATIVE_CONSTRAINTS)
    assert len(set(ids.PRECONDITIONS)) == len(ids.PRECONDITIONS)
    assert len(set(ids.NEGATIVE_CONSTRAINTS)) == len(ids.NEGATIVE_CONSTRAINTS)


def test_matching_does_not_mutate_inputs():
    r = exploit_recipe()
    before = dict(r)
    d = descriptor()
    snapshot = dataclasses.asdict(d)
    matching.match_recipe(r, matching.facts_from_descriptor(d))
    assert r == before and dataclasses.asdict(d) == snapshot
