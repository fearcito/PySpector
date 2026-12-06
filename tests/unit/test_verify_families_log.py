"""Tests for the log-injection family verifier: context analysis (style/escaping/log-file discovery),
payload rendering (harmlessness), plan construction and the ``log-stream`` oracle (``evaluate``/
``precheck``), including false-verification negatives."""
from __future__ import annotations

from typing import Dict, List, Optional

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, SourceInfo
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.log import (
    BENIGN_WORD,
    FORGE_PREFIX,
    LogVerifier,
    analyze_log_context,
    forged_lines,
    forged_record,
    log_method,
    payload_specs,
    render_value,
    single_line_value,
    static_log_files,
)
from pyspector.verify.models import OracleSpec, RequestSpec
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp
import ast


def descriptor(call="logging.info", expression="user", index=1, flow_shape="direct", line=3,
               code="logging.info('login %s', user)", source_name="user") -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "c" * 16, fingerprint="f" * 40, rule_id="LOG741", family="log-injection",
        sink_family="logging", classification="causal", verifier="log",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=index, expression=expression)),
        file_path="app.py", line_number=line, code=code, flow_shape=flow_shape, request_encoding="form",
        source=SourceInfo(expression="request.form.get('%s')" % source_name, kind="http-form", name=source_name),
    )


# --------------------------------------------------------------------------------------------
# log_method
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("call,expected", [
    ("logging.info", "info"), ("logger.warning", "warning"), ("app.logger.error", "error"),
    ("logging.exception", "exception"), ("math.floor", None), ("log.debug", "debug"),
])
def test_log_method(call, expected):
    assert log_method(call) == expected


# --------------------------------------------------------------------------------------------
# analyze_log_context
# --------------------------------------------------------------------------------------------

def test_percent_arg_style():
    source = "def h(user):\n    logging.info('login attempt for user %s', user)\n"
    d = descriptor(code=source.split("\n")[1], line=2)
    lc = analyze_log_context(d, source_text=source)
    assert lc.style == "percent-arg" and not lc.escaped and lc.refusal is None


def test_percent_arg_numeric_conversion_is_refused():
    source = "def h(count):\n    logging.info('total %d items', count)\n"
    d = descriptor(expression="count", index=1, line=2)
    lc = analyze_log_context(d, source_text=source)
    assert lc.refusal and "cannot carry a line break" in lc.refusal


def test_percent_arg_repr_conversion_is_escaped():
    source = "def h(user):\n    logging.info('user=%r', user)\n"
    d = descriptor(expression="user", index=1, line=2)
    lc = analyze_log_context(d, source_text=source)
    assert lc.escaped is True


def test_fstring_message_style():
    source = "def h(actor):\n    logging.error(f'audit event by {actor}')\n"
    d = descriptor(call="logging.error", expression="actor", index=None, line=2, source_name="actor")
    lc = analyze_log_context(d, source_text=source)
    assert lc.style == "fstring" and not lc.escaped


def test_fstring_repr_conversion_is_escaped():
    source = "def h(actor):\n    logging.error(f'audit event by {actor!r}')\n"
    d = descriptor(call="logging.error", expression="actor", index=None, line=2, source_name="actor")
    lc = analyze_log_context(d, source_text=source)
    assert lc.escaped is True


def test_concat_style():
    source = "def h(q):\n    logging.warning('search query: ' + q)\n"
    d = descriptor(call="logging.warning", expression="q", index=None, line=2, source_name="q")
    lc = analyze_log_context(d, source_text=source)
    assert lc.style == "concat"


def test_direct_style():
    source = "def h(user):\n    logging.info(user)\n"
    d = descriptor(expression="user", index=None, line=2)
    lc = analyze_log_context(d, source_text=source)
    assert lc.style == "direct"


def test_json_encoded_value_is_detected():
    source = (
        "def h(user):\n"
        "    payload = json.dumps({'user': user})\n"
        "    logging.info('login attempt %s', payload)\n"
    )
    d = descriptor(expression="payload", index=1, line=3)
    lc = analyze_log_context(d, source_text=source)
    assert lc.json_encoded is True


def test_non_logging_sink_is_refused():
    d = descriptor(call="print")
    lc = analyze_log_context(d, source_text="def h(x):\n    print(x)\n")
    assert lc.refusal and "not a logging call" in lc.refusal


def test_static_log_files_from_basic_config_and_filehandler():
    tree = ast.parse(
        "import logging\n"
        "logging.basicConfig(filename='audit.log', level=logging.INFO)\n"
        "h = logging.FileHandler('errors.log')\n"
        "h2 = logging.handlers.RotatingFileHandler('rot.log', maxBytes=1)\n"
    )
    files = static_log_files(tree)
    assert files == ["audit.log", "errors.log", "rot.log"]


def test_log_files_discovered_from_source_are_recorded_by_the_context():
    source = (
        "import logging\n"
        "logging.basicConfig(filename='audit.log', level=logging.INFO)\n\n"
        "def h(actor):\n"
        "    logging.error(f'audit event by {actor}')\n"
    )
    d = descriptor(call="logging.error", expression="actor", index=None, line=5, source_name="actor")
    lc = analyze_log_context(d, source_text=source)
    assert lc.log_files == ["audit.log"]


def test_without_source_falls_back_to_flow_shape():
    d = descriptor(flow_shape="direct")
    lc = analyze_log_context(d, source_text=None)
    assert lc.style == "direct"


# --------------------------------------------------------------------------------------------
# payload rendering (harmlessness)
# --------------------------------------------------------------------------------------------

def test_payload_specs_order_lf_crlf_cr():
    assert [s.shape_id for s in payload_specs()] == ["lf", "crlf", "cr"]
    assert [s.shape_id for s in payload_specs("crlf")][0] == "crlf"


def test_render_value_shapes_and_harmlessness():
    token = "pysaaaaaaaaaaaaaaaa"
    for spec in payload_specs():
        value = render_value(spec, token)
        assert value.startswith(BENIGN_WORD)
        assert value.endswith(forged_record(token))
        assert spec.separator in value
        # harmless: only the benign word, one separator and the forged-record prefix + token
        body = value[len(BENIGN_WORD):]
        assert body in ("\n" + forged_record(token), "\r\n" + forged_record(token), "\r" + forged_record(token))
    control = single_line_value("pysctl00000000000")
    assert "\n" not in control and "\r" not in control
    assert forged_record("pysctl00000000000") in control


def test_forged_lines_requires_line_start():
    token = "pysaaaaaaaaaaaaaaaa"
    stream = "first line\n" + forged_record(token) + "\nmore\n"
    assert forged_lines(stream, token) == [forged_record(token)]
    # the same text embedded mid-line (no new line started) is not a forged line
    inline = "first line %s more\n" % forged_record(token)
    assert forged_lines(inline, token) == []
    assert forged_lines("\r\n" + forged_record(token), token) == [forged_record(token)]


# --------------------------------------------------------------------------------------------
# plans
# --------------------------------------------------------------------------------------------

class FakeAdapter:
    def variants(self, app, route, descr):
        return ["form", "header"]

    def build_request(self, app, route, descr, value, variant):
        if variant == "header":
            return RequestSpec(method="POST", path="/login", headers={"X-User": value}, encoding=variant)
        return RequestSpec(method="POST", path="/login", form={"user": [value]}, encoding=variant)


class FakeRoute:
    path = "/login"
    methods = ["POST"]
    body_kind = "form"
    params: list = []


class FakeApp:
    framework = "fake"
    app_dir = "."


def make_ctx(d: FindingDescriptor, limit: int = 8, recipe=None) -> PlanContext:
    return PlanContext(descriptor=d, app=FakeApp(), route=FakeRoute(), adapter=FakeAdapter(),
                      canary_factory=CanaryFactory(seed=5), canary_dir="/canary", oracle_url="http://oracle",
                      recipe=recipe or RequestRecipe(), limit=limit)


def test_build_plans_header_variant_is_never_planned():
    d = descriptor()
    ctx = make_ctx(d)
    plans = LogVerifier().build_plans(ctx)
    assert plans and all(p.request.encoding == "form" for p in plans)


def test_build_plans_three_separators_with_fresh_tokens():
    d = descriptor()
    ctx = make_ctx(d)
    plans = LogVerifier().build_plans(ctx)
    assert [p.shape["payload"] for p in plans] == ["lf", "crlf", "cr"]
    tokens = [p.oracle.params["tokens"][0] for p in plans]
    assert len(set(tokens)) == len(tokens)
    for p in plans:
        assert p.oracle.kind == "log-stream"
        assert [c.name for c in p.controls] == ["negative", "legitimate"]
        assert "\n" not in p.controls[0].request.form["user"][0]


def test_build_plans_refuses_numeric_conversion(tmp_path):
    (tmp_path / "app.py").write_text("def h(count):\n    logging.info('total %d items', count)\n")
    d = descriptor(expression="count", index=1, line=2)
    ctx = PlanContext(descriptor=d, app=FakeApp(), route=FakeRoute(), adapter=FakeAdapter(),
                      canary_factory=CanaryFactory(seed=1), canary_dir="/canary", oracle_url="http://oracle",
                      recipe=RequestRecipe(), limit=4, project_root=tmp_path)
    assert LogVerifier().build_plans(ctx) == []
    assert any("cannot carry a line break" in n for n in ctx.notes)


def test_build_plans_respects_recipe_payload_family():
    ctx = make_ctx(descriptor(), recipe=RequestRecipe(payload_family="crlf"))
    plans = LogVerifier().build_plans(ctx)
    assert plans[0].shape["payload"] == "crlf"


def test_build_plans_records_log_files(tmp_path):
    source = (
        "import logging\n"
        "logging.basicConfig(filename='audit.log', level=logging.INFO)\n\n"
        "def h(actor):\n"
        "    logging.error(f'audit event by {actor}')\n"
    )
    (tmp_path / "app.py").write_text(source)
    d = descriptor(call="logging.error", expression="actor", index=None, line=5, source_name="actor")
    ctx = PlanContext(descriptor=d, app=FakeApp(), route=FakeRoute(), adapter=FakeAdapter(),
                      canary_factory=CanaryFactory(seed=2), canary_dir="/canary", oracle_url="http://oracle",
                      recipe=RequestRecipe(), limit=4, project_root=tmp_path)
    plans = LogVerifier().build_plans(ctx)
    assert plans[0].oracle.params["log_files"] == ["audit.log"]


# --------------------------------------------------------------------------------------------
# evaluate() / precheck()
# --------------------------------------------------------------------------------------------

class FakeRun(RunningApp):
    def __init__(self, stream: str = "", files: Optional[Dict[str, bytes]] = None):
        self.stream = stream
        self.files = dict(files or {})

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def request(self, spec):
        return HttpResult(status=200)

    def logs(self):
        return self.stream

    def probe_events(self):
        return []

    def file_exists(self, path):
        return path in self.files

    def read_file(self, path):
        return self.files.get(path)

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


def plan_for(token="pystoken000000000", extra_files=()):
    from pyspector.verify.models import ExploitPlan, SinkTarget

    return ExploitPlan(
        plan_id="p", finding_id="f", family="log-injection", verifier="log", framework="fake",
        sink=SinkTarget(sink_id="f", file="app.py", line=3, call="logging.info"),
        request=RequestSpec(method="POST", path="/login", form={"user": ["x"]}, encoding="form"),
        oracle=OracleSpec(kind="log-stream", params={"tokens": [token], "canary_dir": "/canary",
                                                     "prefix": FORGE_PREFIX, "log_files": list(extra_files)}),
    )


def eval_ctx(plan, run, obs=None, control=None):
    from pyspector.verify.models import ProbeObservation

    observation = obs
    if observation is None and control is None:
        observation = ProbeObservation(sink_id="f", file="app.py", line=3, call="logging.info",
                                       matched_planned_sink=True, carries_canary=True)
    return EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run, observation=observation,
                       control=control)


def test_evaluate_forged_line_in_console_stream():
    token = "pystoken000000000"
    run = FakeRun(stream="noise\n" + forged_record(token) + "\n")
    out = LogVerifier().evaluate(eval_ctx(plan_for(token), run))
    assert out.effect_observed


def test_evaluate_requires_planned_sink_binding():
    token = "pystoken000000000"
    run = FakeRun(stream=forged_record(token) + "\n")
    from pyspector.verify.models import ProbeObservation

    bad = ProbeObservation(sink_id="f", file="app.py", line=3, call="logging.info",
                           matched_planned_sink=True, carries_canary=False)
    out = LogVerifier().evaluate(eval_ctx(plan_for(token), run, obs=bad))
    assert not out.effect_observed and "canary" in out.evidence.detail


def test_evaluate_token_inline_only_is_not_effect():
    token = "pystoken000000000"
    run = FakeRun(stream="noise %s more\n" % forged_record(token))
    out = LogVerifier().evaluate(eval_ctx(plan_for(token), run))
    assert not out.effect_observed
    assert out.evidence.data["token_seen"] is True


def test_evaluate_token_absent_is_not_effect():
    out = LogVerifier().evaluate(eval_ctx(plan_for("pystoken000000000"), FakeRun(stream="unrelated\n")))
    assert not out.effect_observed
    assert out.evidence.data["token_seen"] is False


def test_evaluate_reads_configured_log_file():
    token = "pystoken000000000"
    data = (forged_record(token) + "\n").encode()
    run = FakeRun(stream="", files={"audit.log": data})
    out = LogVerifier().evaluate(eval_ctx(plan_for(token, extra_files=["audit.log"]), run))
    assert out.effect_observed


def test_precheck_refuses_stale_forged_line():
    token = "pystoken000000000"
    run = FakeRun(stream=forged_record(token) + "\n")
    ctx = eval_ctx(plan_for(token), run, control=None)
    ctx.responses = []
    reason = LogVerifier().precheck(ctx)
    assert reason is not None and "already exist" in reason


def test_precheck_passes_when_stream_is_clean():
    run = FakeRun(stream="noise\n")
    ctx = eval_ctx(plan_for("pystoken000000000"), run)
    ctx.responses = []
    assert LogVerifier().precheck(ctx) is None


def test_control_params_select_the_negative_tokens():
    plan = plan_for("pysexploit000000")
    plan.oracle.params["controls"] = {"negative": {"tokens": ["pysctl00000000000"]}}
    plan.controls = [__import__("pyspector.verify.models", fromlist=["ControlSpec"]).ControlSpec(
        name="negative", kind="negative", request=RequestSpec())]
    run = FakeRun(stream="x %s y\n" % forged_record("pysctl00000000000"))
    ctx = eval_ctx(plan, run, control=plan.controls[0])
    out = LogVerifier().evaluate(ctx)
    assert not out.effect_observed            # inline only: the control must not match


def test_log_verifier_is_auto_discovered():
    families_base.reset_registry()
    try:
        verifier = families_base.get_verifier("log")
        assert isinstance(verifier, LogVerifier)
        assert "log" not in families_base.registry_errors()
        assert verifier.families == ("log-injection",) and verifier.oracle_kinds == ("log-stream",)
    finally:
        families_base.reset_registry()
