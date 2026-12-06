"""Dynamic-attribute family verifier: sink classification and refusals, probe-scope widening, write shape
(new attribute read back from persistent state) and read shape (seeded attribute), controls, ``evaluate`` /
``precheck`` positives and negatives (echo is not an effect) and replay consistency.  Offline."""
from __future__ import annotations

import json
import shutil
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from pyspector.findings.model import (
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters.flask import ADAPTER
from pyspector.verify.families import base as families_base
from pyspector.verify.families.attribute import (
    AttributeVerifier,
    attr_sink_kind,
    benign_name,
    key_evidence,
    readback_requests,
    seed_attribute,
    value_input_name,
)
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.code import locate_site
from pyspector.verify.models import ExploitPlan, ProbeObservation, RequestSpec
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.planning import rebind_plan, sink_target_for
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def fixture(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def line_of(root: Path, rel: str, snippet: str) -> int:
    for i, text in enumerate((root / rel).read_text().splitlines(), 1):
        if snippet in text:
            return i
    raise AssertionError(snippet)


def make_descriptor(root: Path, rel: str, snippet: str, *, call: str, source_name: str, route_path: str,
                    arg_index: int = 1, rule: str = "SETATTR831", sink_family: str = "setattr",
                    location: str = "query", methods: Optional[List[str]] = None,
                    default: Optional[str] = None, extra_inputs: Optional[List[InputSpec]] = None) -> FindingDescriptor:
    line = line_of(root, rel, snippet)
    text = (root / rel).read_text().splitlines()[line - 1]
    inputs = [InputSpec(name=source_name, location=location, role="tainted", required=True, default=default)]
    return FindingDescriptor(
        finding_id="pys1-" + "f" * 16, fingerprint="f" * 40, rule_id=rule, family="dynamic-attribute",
        sink_family=sink_family, classification="causal", verifier="attribute",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line, col=text.index(call)),
                      argument=ArgumentInfo(index=arg_index, expression=source_name)),
        file_path=rel, line_number=line, code=snippet, request_encoding=location,
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind="http-%s" % location,
                          name=source_name),
        required_inputs=inputs + list(extra_inputs or []),
        entry=EntryContext(framework="flask", route=RouteContext(path=route_path, methods=methods or ["GET"])))


def plan_ctx(root: Path, descriptor: FindingDescriptor, *, seed: int = 9, limit: int = 8) -> PlanContext:
    app = ADAPTER.discover(root, ADAPTER.detect_all(root)[0])
    route = ADAPTER.resolve_route(app, descriptor)
    assert route is not None
    return PlanContext(descriptor=descriptor, app=app, route=route, adapter=ADAPTER,
                       canary_factory=CanaryFactory(seed=seed), canary_dir="/canary", oracle_url="http://127.0.0.1:9",
                       sink=sink_target_for(descriptor), recipe=RequestRecipe(), limit=limit, project_root=root)


def slot(req: RequestSpec, name: str) -> str:
    if req.json is not None:
        return str(req.json[name])
    if req.form is not None and name in req.form:
        return req.form[name][0]
    return req.query[name][0]


class FakeRun(RunningApp):
    """Serves canned bodies for GET paths (the application state a readback sees)."""

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def __init__(self, pages: Optional[Dict[str, str]] = None) -> None:
        self.pages = dict(pages or {})
        self.requests: List[RequestSpec] = []

    def request(self, spec):
        self.requests.append(spec)
        if spec.path in self.pages:
            return HttpResult(status=200, body=self.pages[spec.path].encode())
        return HttpResult(status=404, body=b"not found")

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return False

    def read_file(self, path):
        return None

    def oracle_hits(self, token=None):
        return []

    def oracle_put(self, name, value):
        pass

    def oracle_get(self, name):
        return None

    def oracle_clear(self):
        pass

    def is_running(self):
        return True

    def stop(self):
        pass


def bound(plan: ExploitPlan) -> ProbeObservation:
    return ProbeObservation(sink_id=plan.sink.sink_id, file=plan.sink.file, line=plan.sink.line, call=plan.sink.call,
                            matched_planned_sink=True, carries_canary=True)


def eval_ctx(plan: ExploitPlan, body: str = "", *, pages: Optional[Dict[str, str]] = None,
             observation: Optional[ProbeObservation] = None, control: Optional[str] = None,
             status: int = 200) -> EvalContext:
    ctl = [c for c in plan.controls if c.name == control][0] if control else None
    return EvalContext(plan=plan, responses=[HttpResult(status=status, body=body.encode())], run=FakeRun(pages),
                       observation=observation, control=ctl)


@pytest.fixture()
def mass(tmp_path):
    root = fixture(tmp_path, "attr_setattr_mass")
    d = make_descriptor(root, "app.py", "setattr(profile, field, value)", call="setattr", source_name="field",
                        route_path="/profile/update", location="form", methods=["POST"],
                        extra_inputs=[InputSpec(name="value", location="form", role="sibling")])
    return root, d


@pytest.fixture()
def lookup(tmp_path):
    root = fixture(tmp_path, "attr_getattr_ns")
    d = make_descriptor(root, "app.py", "getattr(ns, field", call="getattr", source_name="field",
                        route_path="/lookup", rule="GETATTR828", sink_family="getattr")
    return root, d


@pytest.fixture()
def has(tmp_path):
    root = fixture(tmp_path, "attr_hasattr_ns")
    d = make_descriptor(root, "app.py", "hasattr(ns, field)", call="hasattr", source_name="field",
                        route_path="/has", rule="HASATTR837", sink_family="hasattr")
    return root, d


@pytest.fixture()
def write_plan(mass) -> ExploitPlan:
    root, d = mass
    return AttributeVerifier().build_plans(plan_ctx(root, d))[0]


@pytest.fixture()
def read_plan(lookup) -> ExploitPlan:
    root, d = lookup
    return AttributeVerifier().build_plans(plan_ctx(root, d))[0]


# --------------------------------------------------------------------------------------------
# registry / classification / refusals
# --------------------------------------------------------------------------------------------

def test_verifier_is_registered():
    families_base.reset_registry()
    assert isinstance(families_base.get_verifier("attribute"), AttributeVerifier)
    assert "attribute" not in families_base.registry_errors()


@pytest.mark.parametrize("call,kind", [("getattr", "getattr"), ("setattr", "setattr"), ("builtins.delattr", "delattr"),
                                       ("hasattr", "hasattr"), ("vars", "vars"), ("dir", "dir"), ("eval", "unknown")])
def test_attr_sink_kind(call, kind):
    assert attr_sink_kind(call) == kind


@pytest.mark.parametrize("call,needle", [("delattr", "delattr"), ("vars", "enumerates"), ("dir", "enumerates")])
def test_delattr_vars_dir_are_refused(mass, call, needle):
    root, d = mass
    d.sink.call = call
    ctx = plan_ctx(root, d)
    assert AttributeVerifier().build_plans(ctx) == []
    assert needle in ctx.notes[0]


def test_getattr_hasattr_widen_the_probe_scope_setattr_does_not(mass, lookup):
    verifier = AttributeVerifier()
    _, dm = mass
    _, dl = lookup
    assert verifier.sink_targets(dm)[0].argument_index == 1
    widened = verifier.sink_targets(dl)[0]
    assert widened.argument_index is None and widened.argument_keyword is None
    assert widened.file == dl.sink.location.file and widened.call == "getattr"


# --------------------------------------------------------------------------------------------
# static helpers
# --------------------------------------------------------------------------------------------

def test_value_input_name_and_benign_name(mass):
    root, d = mass
    site = locate_site(d, (root / "app.py").read_text())
    assert value_input_name(site) == "value"
    assert benign_name(d) == "pyspector"
    d.required_inputs[0].default = "nickname"
    assert benign_name(d) == "nickname"
    d.required_inputs[0].default = "not an identifier!"
    assert benign_name(d) == "pyspector"


def test_value_input_name_none_for_constant_value(tmp_path):
    root = tmp_path / "c"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/s", methods=["POST"])
        def s():
            field = request.form.get("field", "a")
            setattr(object(), field, 1)
            return "ok"
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", "setattr(object(), field, 1)", call="setattr", source_name="field",
                        route_path="/s", location="form", methods=["POST"])
    assert value_input_name(locate_site(d, (root / "app.py").read_text())) is None


def test_readback_requests_are_get_routes_without_path_params(mass):
    root, d = mass
    ctx = plan_ctx(root, d)
    reqs = readback_requests(ctx)
    assert [r.path for r in reqs] == ["/health", "/profile"]
    assert all(r.method == "GET" for r in reqs)


@pytest.mark.parametrize("text,name,value,expected", [
    ('{"tok": "val"}', "tok", None, True),
    ('{"tok": "val"}', "tok", "val", True),
    ('{"tok": "other"}', "tok", "val", False),
    ("{'tok': 'val'}", "tok", "val", True),
    ("tok=val", "tok", "val", True),
    ('{"prefixtok": 1}', "tok", None, False),             # a different, longer name
    ('{"error": "unknown field tok"}', "tok", None, False),  # echoed as text, not a key
    ('{"field": "tok"}', "tok", None, False),             # echoed as a VALUE
    ('{"tok2": 1}', "tok", None, False),
])
def test_key_evidence(text, name, value, expected):
    assert key_evidence(text, name, value) is expected


def test_seed_attribute_places_the_pair_in_every_carrier():
    req = RequestSpec(method="POST", form={"a": ["1"]}, json=None)
    seed_attribute(req, "pysattr", "tok")
    assert req.query["pysattr"] == ["tok"] and req.form["pysattr"] == ["tok"]
    req2 = RequestSpec(method="POST", json={"a": 1}, encoding="json")
    seed_attribute(req2, "pysattr", "tok")
    assert req2.json["pysattr"] == "tok"


# --------------------------------------------------------------------------------------------
# build_plans
# --------------------------------------------------------------------------------------------

def test_write_plan_payload_controls_and_state(write_plan):
    p = write_plan.oracle.params
    name_token, ctl_token, value_token = p["tokens"]
    assert write_plan.oracle.kind == "state-differential" and p["mode"] == "write"
    assert slot(write_plan.request, "field") == name_token
    assert slot(write_plan.request, "value") == value_token
    assert name_token.isidentifier() and name_token.isalnum()
    neg = [c for c in write_plan.controls if c.kind == "negative"][0]
    assert slot(neg.request, "field") == "pyspector" and slot(neg.request, "value") == ctl_token
    legit = [c for c in write_plan.controls if c.kind == "legitimate"][0]
    assert slot(legit.request, "field") == "pyspector"
    assert [r["path"] for r in p["readback"]] == ["/health", "/profile"]
    assert write_plan.request.method == "POST" and write_plan.request.encoding == "form"
    # the sink scope stays the attribute-name argument
    assert write_plan.sink.argument_index == 1


def test_write_plan_without_readback_routes_is_refused(tmp_path):
    root = tmp_path / "wo"
    root.mkdir()
    (root / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request
        app = Flask(__name__)
        obj = object

        @app.route("/set", methods=["POST"])
        def s():
            field = request.form.get("field", "a")
            setattr(obj, field, 1)
            return "ok"
        '''))
    (root / "requirements.txt").write_text("flask\n")
    d = make_descriptor(root, "app.py", "setattr(obj, field, 1)", call="setattr", source_name="field",
                        route_path="/set", location="form", methods=["POST"])
    ctx = plan_ctx(root, d)
    assert AttributeVerifier().build_plans(ctx) == [] and "read back" in ctx.notes[0]


def test_read_plan_seeds_a_constant_attribute_and_widens_the_scope(read_plan):
    p = read_plan.oracle.params
    seed, ctl, legit = p["tokens"]
    assert read_plan.oracle.kind == "attribute-probe" and p["call"] == "getattr"
    assert read_plan.request.query == {"field": ["pysattr"], "pysattr": [seed]}
    assert read_plan.sink.argument_index is None and read_plan.sink.argument_keyword is None
    neg = [c for c in read_plan.controls if c.kind == "negative"][0]
    assert neg.request.query == {"field": ["pysnone"], "pysattr": [ctl]}
    lg = [c for c in read_plan.controls if c.kind == "legitimate"][0]
    assert lg.request.query["field"] == ["pyspector"] and lg.request.query["pyspector"] == [legit]
    assert len({seed, ctl, legit}) == 3


def test_hasattr_plan(has):
    root, d = has
    plan = AttributeVerifier().build_plans(plan_ctx(root, d))[0]
    assert plan.oracle.params["call"] == "hasattr" and plan.shape["payload"] == "hasattr-seeded-attribute"


def test_values_fresh_and_limit(lookup):
    root, d = lookup
    ctx = plan_ctx(root, d)
    plan = AttributeVerifier().build_plans(ctx)[0]
    assert all(t in ctx.canary_factory.issued for t in plan.oracle.params["tokens"])
    other = AttributeVerifier().build_plans(plan_ctx(root, d, seed=77))[0]
    assert set(plan.oracle.params["tokens"]).isdisjoint(other.oracle.params["tokens"])
    assert len(AttributeVerifier().build_plans(plan_ctx(root, d, limit=1))) == 1


# --------------------------------------------------------------------------------------------
# evaluate: write shape
# --------------------------------------------------------------------------------------------

def test_write_positive_needs_persistent_key_and_bound_sink(write_plan):
    name, _ctl, value = write_plan.oracle.params["tokens"]
    state = {"/profile": json.dumps({"nickname": "guest", name: value})}
    out = AttributeVerifier().evaluate(eval_ctx(write_plan, "{}", pages=state, observation=bound(write_plan)))
    assert out.effect_observed and out.evidence.kind == "state-differential"
    # the same state without a bound observation is not an effect (the sink was not reached by this request)
    assert not AttributeVerifier().evaluate(eval_ctx(write_plan, "{}", pages=state, observation=None)).effect_observed
    for field in ("matched_planned_sink", "carries_canary"):
        obs = bound(write_plan)
        setattr(obs, field, False)
        assert not AttributeVerifier().evaluate(eval_ctx(write_plan, "{}", pages=state, observation=obs)).effect_observed


def test_write_echo_in_the_response_or_wrong_value_is_not_an_effect(write_plan):
    name, _ctl, value = write_plan.oracle.params["tokens"]
    echo = json.dumps({name: value, "ok": True})
    # the exploit RESPONSE dumps the key (an echoing handler) but nothing persists in application state
    out = AttributeVerifier().evaluate(eval_ctx(write_plan, echo, pages={"/profile": '{"nickname": "guest"}'},
                                                observation=bound(write_plan), status=200))
    assert not out.effect_observed
    # an error mapping persisted somewhere: the name appears as text / with a foreign value
    pages = {"/profile": json.dumps({"error": "unknown field %s" % name, name: "something else"})}
    assert not AttributeVerifier().evaluate(eval_ctx(write_plan, "", pages=pages,
                                                     observation=bound(write_plan))).effect_observed


def test_write_precheck_discards_pre_existing_state(write_plan):
    name = write_plan.oracle.params["tokens"][0]
    verifier = AttributeVerifier()
    assert verifier.precheck(eval_ctx(write_plan, pages={"/profile": '{"nickname": "guest"}'})) is None
    reason = verifier.precheck(eval_ctx(write_plan, pages={"/profile": json.dumps({name: "x"})}))
    assert reason and "already visible" in reason


def test_write_control_only_fails_when_the_control_wrote_the_canary_key(write_plan):
    name, ctl, value = write_plan.oracle.params["tokens"]
    # persisted state from the exploit request (value = exploit's) must not fail the control
    persisted = {"/profile": json.dumps({name: value})}
    assert not AttributeVerifier().evaluate(eval_ctx(write_plan, pages=persisted, control="negative")).effect_observed
    # an app that wrote the control's value under the exploit's key makes the control fail
    wrote = {"/profile": json.dumps({name: ctl})}
    assert AttributeVerifier().evaluate(eval_ctx(write_plan, pages=wrote, control="negative")).effect_observed


def test_write_readbacks_are_only_issued_after_the_sink_was_bound(write_plan):
    run = FakeRun({"/profile": "{}"})
    ctx = EvalContext(plan=write_plan, responses=[HttpResult(status=200, body=b"{}")], run=run, observation=None)
    assert not AttributeVerifier().evaluate(ctx).effect_observed
    assert run.requests == []                                    # cheap while polling an unreached sink


# --------------------------------------------------------------------------------------------
# evaluate: read shape
# --------------------------------------------------------------------------------------------

def test_read_positive_and_negatives(read_plan):
    seed, ctl, _legit = read_plan.oracle.params["tokens"]
    verifier = AttributeVerifier()
    assert verifier.evaluate(eval_ctx(read_plan, "value: %s" % seed, observation=bound(read_plan))).effect_observed
    assert not verifier.evaluate(eval_ctx(read_plan, "value: %s" % seed, observation=None)).effect_observed
    obs = bound(read_plan)
    obs.carries_canary = False
    assert not verifier.evaluate(eval_ctx(read_plan, "value: %s" % seed, observation=obs)).effect_observed
    assert not verifier.evaluate(eval_ctx(read_plan, "value: n/a", observation=bound(read_plan))).effect_observed
    assert not verifier.evaluate(eval_ctx(read_plan, "", observation=bound(read_plan), status=500)).effect_observed


def test_read_control_catches_argument_echoing_pages(read_plan):
    seed, ctl, _legit = read_plan.oracle.params["tokens"]
    verifier = AttributeVerifier()
    assert not verifier.evaluate(eval_ctx(read_plan, "value: n/a", control="negative")).effect_observed
    # the page dumps the request arguments: the control's seeded token shows up too -> control fails
    assert verifier.evaluate(eval_ctx(read_plan, "args: %s" % ctl, control="negative")).effect_observed


def test_hasattr_evaluate_uses_the_truthy_answer(has):
    root, d = has
    plan = AttributeVerifier().build_plans(plan_ctx(root, d))[0]
    verifier = AttributeVerifier()
    assert verifier.evaluate(eval_ctx(plan, "present: True", observation=bound(plan))).effect_observed
    assert not verifier.evaluate(eval_ctx(plan, "present: False", observation=bound(plan))).effect_observed
    assert not verifier.evaluate(eval_ctx(plan, "present: True", observation=None)).effect_observed
    assert verifier.evaluate(eval_ctx(plan, "present: True", control="negative")).effect_observed   # control sees True: fails
    assert not verifier.evaluate(eval_ctx(plan, "present: False", control="negative")).effect_observed


def test_missing_tokens_are_negative(read_plan):
    read_plan.oracle.params["tokens"] = []
    assert not AttributeVerifier().evaluate(eval_ctx(read_plan, "x")).effect_observed


# --------------------------------------------------------------------------------------------
# replay
# --------------------------------------------------------------------------------------------

def test_rebound_read_plan_keeps_constant_names_and_moves_tokens(read_plan):
    old = read_plan.oracle.params["tokens"][0]
    new = "pysreplay0123456789"
    rebound = rebind_plan(read_plan, [(old, new)])
    assert rebound.request.query == {"field": ["pysattr"], "pysattr": [new]}
    out = AttributeVerifier().evaluate(eval_ctx(rebound, "value: %s" % new, observation=bound(rebound)))
    assert out.effect_observed
    assert not AttributeVerifier().evaluate(eval_ctx(rebound, "value: %s" % old,
                                                     observation=bound(rebound))).effect_observed


def test_rebound_write_plan_moves_name_and_value_together(write_plan):
    name, _ctl, value = write_plan.oracle.params["tokens"]
    new_name, new_value = "pysnewname0123456789", "pysnewvalue012345678"
    rebound = rebind_plan(write_plan, [(name, new_name), (value, new_value)])
    assert slot(rebound.request, "field") == new_name and slot(rebound.request, "value") == new_value
    state = {"/profile": json.dumps({new_name: new_value})}
    assert AttributeVerifier().evaluate(eval_ctx(rebound, pages=state, observation=bound(rebound))).effect_observed
    stale = {"/profile": json.dumps({name: value})}
    assert not AttributeVerifier().evaluate(eval_ctx(rebound, pages=stale, observation=bound(rebound))).effect_observed
