"""JSON schemas finding-v2 / report-v2: generated fields validate; invalid examples are rejected."""
import copy
import json
from pathlib import Path

import jsonschema
import pytest

from pyspector.fix.models import FIX_OUTCOMES, PROOF_SANDWICH_STEPS, FixResult, ProofStep
from pyspector.findings import enrich
from pyspector.findings import model as M
from pyspector.verify import models as V

SCHEMA_DIR = Path(M.__file__).resolve().parent.parent / "schemas"


def load(name):
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


FINDING = load("finding-v2.schema.json")
REPORT = load("report-v2.schema.json")


def validator(schema):
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


FV, RV = validator(FINDING), validator(REPORT)


class FakeIssue:
    rule_id, description, severity, cwe, remediation = "PY103", "d", "Severity.High", "CWE-78", "r"
    file_path, line_number, code = "/repo/app.py", 7, "os.system(request.args.get('host'))"

    def __init__(self, semantic_json=None, **kw):
        self.semantic_json = semantic_json
        self.__dict__.update(kw)

    def get_fingerprint(self):
        return "f" * 40


SEM = json.dumps({
    "v": 1, "kind": "taint",
    "function": {"name": "ping", "qualname": "ping", "line": 5, "decorators": ["app.route('/ping')"]},
    "source": {"expression": "request.args.get('host')", "kind": "http-query", "name": "host", "line": 7, "col": 14},
    "sink": {"call": "os.system", "arg_index": 0, "arg_expression": "request.args.get('host')", "line": 7, "col": 4},
    "trace": [{"kind": "source", "file": "/repo/app.py", "line": 7}],
    "flow_shape": "direct",
    "framework": {"name": "flask", "route": {"path": "/ping", "methods": ["GET"]}, "auth": {"required": False}},
    "inputs": {"names": [{"name": "host", "location": "query"}], "encoding": "query"},
})


def issue_dict(with_semantic=True, **kw):
    issue = FakeIssue(SEM if with_semantic else None, **kw)
    return enrich.issue_v2_dict(issue, enrich.descriptor_from_issue(issue, "/repo"))


def verified_result():
    plan = V.ExploitPlan(
        plan_id="p1", finding_id="pys1-0123456789abcdef", family="command-injection", verifier="command",
        framework="flask", sink=V.SinkTarget(sink_id="s", file="app.py", line=7, call="os.system"),
        request=V.RequestSpec(path="/ping", query={"host": ["x"]}),
        oracle=V.OracleSpec(kind="canary-file"), operators=["encoding:url"])
    return V.VerificationResult(
        finding_id=plan.finding_id, outcome="verified", verifier="command", framework="flask", runtime="docker",
        plan=plan, attempts=[V.AttemptRecord(strategy="native:query", effect_observed=True)],
        controls=[V.ControlResult(name="benign", kind="negative", passed=True, effect_observed=False, status=200),
                  V.ControlResult(name="legit", kind="legitimate", passed=True, status=200)],
        sink_observation=V.ProbeObservation(sink_id="s", file="app.py", line=7, call="os.system",
                                            matched_planned_sink=True, carries_canary=True),
        oracle=V.OracleEvidence(kind="canary-file", observed=True, detail="marker appeared"),
        reproduction=V.Reproduction(requests=[V.RequestSpec(path="/ping", query={"host": ["x"]})]),
        timing={"total_s": 1.5})


def proven_fix():
    steps = [ProofStep(name=n, passed=True) for n in PROOF_SANDWICH_STEPS]
    return FixResult(finding_id="pys1-0123456789abcdef", outcome="proven", operator="shell-free-argv",
                     file="app.py", files=["app.py"], diff="--- a\n+++ b\n@@\n-x\n+y\n", steps=steps,
                     benign_status=200, timing={"total_s": 2.0})


def report(issues, **extra):
    base = {"schema_version": 2, "scanner": {"name": "pyspector", "version": "0.1.7"},
            "summary": {"issue_count": len(issues)}, "issues": issues}
    base.update(extra)
    return base


def errors(validator_, doc):
    return sorted(validator_.iter_errors(doc), key=lambda e: list(e.path))


# ---- schemas are valid and in sync with the model vocabularies -------------------------------------

def test_schemas_are_draft_2020_12():
    for schema in (FINDING, REPORT):
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["type"] == "object"


def test_schema_enums_match_the_model_vocabularies():
    d = FINDING["$defs"]
    assert d["source"]["properties"]["kind"]["enum"] == list(M.SOURCE_KINDS)
    assert d["trace_step"]["properties"]["kind"]["enum"] == list(M.TRACE_KINDS)
    assert d["input"]["properties"]["location"]["enum"] == list(M.INPUT_LOCATIONS)
    props = FINDING["properties"]
    assert props["classification"]["enum"] == list(M.CLASSIFICATIONS)
    assert props["flow_shape"]["enum"] == list(M.FLOW_SHAPES)
    assert props["inputs"]["properties"]["encoding"]["enum"] == list(M.REQUEST_ENCODINGS)
    rd = REPORT["$defs"]
    assert rd["exploitation"]["properties"]["outcome"]["enum"] == list(V.OUTCOMES)
    assert rd["fix"]["properties"]["outcome"]["enum"] == list(FIX_OUTCOMES)


def test_report_embeds_the_finding_schema_without_drift():
    embedded = copy.deepcopy(REPORT["$defs"]["issue"])
    for key in ("exploitation", "poc", "fix"):
        embedded["properties"].pop(key)
    embedded["allOf"] = embedded["allOf"][:1]  # drop the verified -> poc rule
    standalone = copy.deepcopy(FINDING)
    for key in ("$schema", "$id", "title", "description", "$defs"):
        standalone.pop(key)
    assert embedded == standalone
    for name, definition in FINDING["$defs"].items():
        assert REPORT["$defs"][name] == definition


def test_report_requires_no_external_references():
    refs = []

    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                refs.append(node["$ref"])
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(REPORT)
    walk(FINDING)
    assert refs and all(r.startswith("#/$defs/") for r in refs)


# ---- generated fields validate -----------------------------------------------------------------

@pytest.mark.parametrize("with_semantic", [True, False])
def test_generated_issue_validates(with_semantic):
    d = issue_dict(with_semantic)
    assert errors(FV, d) == []
    assert errors(RV, report([d])) == []
    if with_semantic:
        assert d["classification"] == "causal" and d["verifier"] == "command"
    else:
        assert d["source"] is None and d["classification"] == "static-only"


def test_extra_properties_are_allowed():
    d = issue_dict()
    d["future_key"] = {"anything": 1}
    assert errors(FV, d) == []
    assert errors(RV, report([d], future_top_level=True)) == []


def test_report_with_verify_and_fix_validates():
    d = issue_dict()
    d.update(verified_result().to_report_fields())
    d.update(proven_fix().to_report_fields())
    assert d["exploitation"]["outcome"] == "verified" and d["fix"]["outcome"] == "proven"
    doc = report([d], verify={"mode": "strict", "runtime": "docker", "summary": {"verified": 1}},
                 git={"revision": "abc123"})
    assert errors(RV, doc) == []


@pytest.mark.parametrize("outcome", [o for o in V.OUTCOMES if o != "verified"])
def test_non_verified_outcomes_need_no_proof(outcome):
    d = issue_dict()
    d["exploitation"] = {"outcome": outcome, "tried": 0, "reason": "because"}
    assert errors(RV, report([d])) == []


@pytest.mark.parametrize("outcome", [o for o in FIX_OUTCOMES if o != "proven"])
def test_non_proven_fix_outcomes_need_no_proof(outcome):
    d = issue_dict()
    d["fix"] = {"outcome": outcome, "reason": "because"}
    assert errors(RV, report([d])) == []


def test_downgraded_unproven_verification_validates():
    res = verified_result()
    res.controls = []  # proof_errors() fails -> to_report_fields downgrades to inconclusive
    d = issue_dict()
    d.update(res.to_report_fields())
    assert d["exploitation"]["outcome"] == "inconclusive"
    assert errors(RV, report([d])) == []


# ---- invalid examples ----------------------------------------------------------------------------

def test_missing_v1_key_is_rejected():
    for key in enrich.V1_KEYS:
        d = issue_dict()
        d.pop(key)
        assert errors(FV, d), key


@pytest.mark.parametrize("key", ["finding_id", "fingerprint", "family", "sink_family", "classification",
                                 "source", "sink", "trace", "entry", "inputs", "flow_shape"])
def test_missing_v2_key_is_rejected(key):
    d = issue_dict()
    d.pop(key)
    assert errors(FV, d)


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(finding_id="pys1-ZZZZ"),
    lambda d: d.update(finding_id="abcd"),
    lambda d: d.update(classification="maybe"),
    lambda d: d.update(flow_shape="spiral"),
    lambda d: d["source"].update(kind="http-telepathy"),
    lambda d: d["inputs"].update(encoding="pigeon"),
    lambda d: d["sink"].pop("call"),
    lambda d: d["sink"]["location"].update(line="seven"),
    lambda d: d["trace"].append({"kind": "teleport", "location": {"file": "a", "line": 1}}),
    lambda d: d["inputs"]["required"].append({"name": "x", "location": "telepathy"}),
    lambda d: d.update(line_number="7"),
    lambda d: d.update(verifier=None),
])
def test_invalid_finding_is_rejected(mutate):
    d = issue_dict()
    mutate(d)
    assert errors(FV, d)
    assert errors(RV, report([d]))


def test_causal_finding_requires_a_verifier():
    d = issue_dict()
    d.pop("verifier")
    assert errors(FV, d)


def test_report_top_level_requirements():
    d = issue_dict()
    assert errors(RV, {k: v for k, v in report([d]).items() if k != "schema_version"})
    assert errors(RV, report([d], schema_version=1))
    assert errors(RV, {k: v for k, v in report([d]).items() if k != "scanner"})
    assert errors(RV, {k: v for k, v in report([d]).items() if k != "issues"})
    assert errors(RV, report([d], summary={}))
    assert errors(RV, report([d], summary={"issue_count": -1}))
    assert errors(RV, report([d], scanner={"name": "x"}))


# verified requires complete proof -----------------------------------------------------------------

def verified_issue():
    d = issue_dict()
    d.update(verified_result().to_report_fields())
    assert errors(RV, report([d])) == []
    return d


@pytest.mark.parametrize("name,mutate", [
    ("no controls key", lambda e: e.pop("controls")),
    ("empty controls", lambda e: e.update(controls=[])),
    ("only legitimate control", lambda e: e.update(controls=[c for c in e["controls"] if c["kind"] != "negative"])),
    ("failed control", lambda e: e["controls"][1].update(passed=False)),
    ("negative control produced the effect", lambda e: e["controls"][0].update(effect_observed=True)),
    ("no evidence", lambda e: e.pop("evidence")),
    ("no sink evidence", lambda e: e["evidence"].pop("sink")),
    ("no oracle evidence", lambda e: e["evidence"].pop("oracle")),
    ("sink not matched", lambda e: e["evidence"]["sink"].update(matched_planned_sink=False)),
    ("canary absent from sink", lambda e: e["evidence"]["sink"].update(carries_canary=False)),
    ("oracle not observed", lambda e: e["evidence"]["oracle"].update(observed=False)),
    ("weak oracle http-status", lambda e: e["evidence"]["oracle"].update(kind="http-status")),
    ("weak oracle response-time", lambda e: e["evidence"]["oracle"].update(kind="response-time")),
    ("empty oracle kind", lambda e: e["evidence"]["oracle"].update(kind="")),
])
def test_verified_without_complete_proof_is_rejected(name, mutate):
    d = verified_issue()
    mutate(d["exploitation"])
    assert errors(RV, report([d])), name


def test_verified_requires_poc():
    d = verified_issue()
    d.pop("poc")
    assert errors(RV, report([d]))


def test_verified_outcome_is_the_only_one_needing_controls():
    d = verified_issue()
    d["exploitation"]["outcome"] = "not-reproduced"
    d["exploitation"].pop("controls")
    d["exploitation"].pop("evidence")
    d.pop("poc")
    assert errors(RV, report([d])) == []


def test_unknown_exploitation_outcome_is_rejected():
    d = issue_dict()
    d["exploitation"] = {"outcome": "pwned", "tried": 1}
    assert errors(RV, report([d]))


# proven requires all six steps ---------------------------------------------------------------------

def proven_issue():
    d = issue_dict()
    d.update(proven_fix().to_report_fields())
    assert errors(RV, report([d])) == []
    return d


@pytest.mark.parametrize("step", PROOF_SANDWICH_STEPS)
def test_proven_fix_missing_a_step_is_rejected(step):
    d = proven_issue()
    d["fix"]["validation"]["steps"] = [s for s in d["fix"]["validation"]["steps"] if s["name"] != step]
    assert errors(RV, report([d]))


@pytest.mark.parametrize("step", PROOF_SANDWICH_STEPS)
def test_proven_fix_with_a_failed_step_is_rejected(step):
    d = proven_issue()
    for s in d["fix"]["validation"]["steps"]:
        if s["name"] == step:
            s["passed"] = False
    assert errors(RV, report([d]))


@pytest.mark.parametrize("name,mutate", [
    ("no validation", lambda f: f.pop("validation")),
    ("no diff", lambda f: f.pop("diff")),
    ("blank diff", lambda f: f.update(diff="  \n")),
    ("no operator", lambda f: f.pop("operator")),
    ("unknown outcome", lambda f: f.update(outcome="fixed")),
])
def test_proven_fix_other_requirements(name, mutate):
    d = proven_issue()
    mutate(d["fix"])
    assert errors(RV, report([d])), name


def test_unproven_fix_with_failed_steps_is_valid():
    d = issue_dict()
    fix = proven_fix()
    fix.steps[3].passed = False
    fix.outcome = "unproven"
    d.update(fix.to_report_fields())
    assert d["fix"]["outcome"] == "unproven"
    assert errors(RV, report([d])) == []


def test_fix_result_downgrade_matches_the_schema_rule():
    fix = proven_fix()
    fix.steps.pop()  # claims proven, proof incomplete -> the model downgrades to unproven
    d = issue_dict()
    d.update(fix.to_report_fields())
    assert d["fix"]["outcome"] == "unproven"
    assert errors(RV, report([d])) == []


def test_unverified_result_with_partial_evidence_validates():
    res = V.VerificationResult(
        finding_id="pys1-0123456789abcdef", outcome="not-reproduced", reason="no effect",
        oracle=V.OracleEvidence(kind="canary-file", observed=False))
    fields = res.to_report_fields()
    assert fields["exploitation"]["evidence"]["sink"] is None  # the model keeps explicit nulls
    d = issue_dict()
    d.update(fields)
    assert errors(RV, report([d])) == []
