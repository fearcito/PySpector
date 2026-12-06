"""Regression tests for the verification-engine review findings (replay raw effect, failure containment,
infrastructure-vs-security verdicts, loopback binding, sink attribution).  Real LocalSandbox, stdlib apps."""
from __future__ import annotations

import sys

import pytest

from pyspector.verify import engine as engine_module
from pyspector.verify.families.base import EvalContext, EvalOutcome
from pyspector.verify.families.command import CommandVerifier
from pyspector.verify.pipeline import EngineExploitRunner
from test_verify_engine_command import SERVER_SOURCE, line_of, make_descriptor, make_engine, make_route, write_project

pytestmark = pytest.mark.usefixtures("disposable")


@pytest.fixture()
def disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


class _GatedCommand(CommandVerifier):
    """A command verifier whose exploit verdict is gated on sink binding, like path/sql/ssti/code/log/..."""

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        out = super().evaluate(ctx)
        if ctx.control is None and out.effect_observed:
            obs = ctx.observation
            if obs is None or not (obs.matched_planned_sink and obs.carries_canary):
                return EvalOutcome(False, out.evidence, out.notes)
        return out


def test_replay_judges_a_line_shifting_noop_patch_by_the_raw_oracle_effect(tmp_path, monkeypatch):
    """BLOCKER: a binding-gated verifier saw 'no effect' whenever the sink line moved, so a no-op patch
    (comment lines above an unchanged vulnerable call) looked like a fix."""
    gated = _GatedCommand()
    monkeypatch.setattr(engine_module, "verifier_for", lambda descriptor: gated)
    root = write_project(tmp_path / "orig")
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "e" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    result = engine.verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "verified", result.reason

    same = engine.replay(write_project(tmp_path / "same"), result.plan, descriptor)
    assert same.effect_observed and same.oracle_effect and same.sink_observed

    shifted = write_project(tmp_path / "shifted", "# a\n# b\n# c\n" + SERVER_SOURCE)
    outcome = engine.replay(shifted, result.plan, descriptor)
    assert outcome.effect_observed is False and outcome.sink_observed is False   # bound verdict: not reproduced
    assert outcome.oracle_effect is True                                          # raw effect: still exploitable
    got = EngineExploitRunner(engine).run(shifted, result.plan, descriptor)
    assert got.effect_observed is True and got.bound_effect is False


def test_replay_of_a_real_fix_stays_blocked_with_a_gated_verifier(tmp_path, monkeypatch):
    gated = _GatedCommand()
    monkeypatch.setattr(engine_module, "verifier_for", lambda descriptor: gated)
    root = write_project(tmp_path / "orig")
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "f" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    result = engine.verify([descriptor])[descriptor.finding_id]
    fixed = write_project(tmp_path / "fixed", SERVER_SOURCE.replace(
        'os.system("ping -c 1 " + host)                        # VULNERABLE',
        'os.system("ping -c 1 " + __import__("shlex").quote(host))'))
    outcome = engine.replay(fixed, result.plan, descriptor)
    assert outcome.oracle_effect is False and outcome.effect_observed is False
    assert all(c.passed for c in outcome.controls)


def test_proof_rejects_a_noop_patch_for_a_gated_family(tmp_path, monkeypatch):
    """The whole sandwich: a shifted no-op patch must never be 'proven'."""
    from pyspector.fix.engine import FixProposal
    from pyspector.fix.proof import prove_fix

    gated = _GatedCommand()
    monkeypatch.setattr(engine_module, "verifier_for", lambda descriptor: gated)
    root = write_project(tmp_path / "orig")
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "d" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    result = engine.verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "verified", result.reason

    class _Tests:
        def run(self, tree, files):
            from pyspector.fix.tests_runner import TestOutcome
            return TestOutcome(ran=True, passed=True, command="fake", summary="ok")

    original = (root / "server.py").read_bytes()
    proposal = FixProposal(finding_id=descriptor.finding_id, operator="noop", params={}, edits=[], diff="--- a/server.py\n+++ b/server.py\n@@ -1 +1,4 @@\n+# a\n",
                           file="server.py", files=["server.py"], originals={"server.py": original},
                           new_contents={"server.py": b"# a\n# b\n# c\n" + original})
    fix = prove_fix(root, descriptor, result, proposal, EngineExploitRunner(engine), _Tests())
    assert fix.outcome != "proven", fix.reason
    assert "blocked" in fix.reason or "exploit-blocked" in fix.reason or "still" in fix.reason


# --------------------------------------------------------------------------------------------
# sink attribution: the effect must come from the planned call
# --------------------------------------------------------------------------------------------

TWO_SINKS = SERVER_SOURCE.replace('''        if u.path == "/run_broken":''', '''        if u.path == "/two":
            os.system("echo " + shlex.quote(host))                     # SAFE_SINK
            os.system("echo " + host)                                  # OTHER_SINK
            return self._send(200, b"done")
        if u.path == "/die":
            os._exit(1) if host else os.system("true " + host)         # DIES
        if u.path == "/run_broken":''')
assert "SAFE_SINK" in TWO_SINKS


def test_a_safe_planned_sink_is_not_credited_with_another_sinks_effect(tmp_path):
    root = write_project(tmp_path / "two", TWO_SINKS)
    safe = make_descriptor("/two", line_of(TWO_SINKS, "SAFE_SINK"), "pys1-" + "1" * 16)
    other = make_descriptor("/two", line_of(TWO_SINKS, "OTHER_SINK"), "pys1-" + "2" * 16)
    engine = make_engine(root, {"/two": make_route("/two")})
    results = engine.verify([safe, other])
    assert results[safe.finding_id].outcome != "verified", results[safe.finding_id].reason
    assert "attributable" in results[safe.finding_id].reason
    # the genuinely vulnerable sink of the same handler is attributed correctly (and the other one is
    # ambiguous because the safe call also carries the token but did not run the payload)
    assert results[other.finding_id].outcome in ("verified", "inconclusive")


def test_a_single_vulnerable_sink_is_still_attributed_and_verified(tmp_path):
    root = write_project(tmp_path / "one")
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "3" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    assert engine.verify([descriptor])[descriptor.finding_id].outcome == "verified"


# --------------------------------------------------------------------------------------------
# infrastructure faults are inconclusive, never not-reproduced
# --------------------------------------------------------------------------------------------

def test_an_app_that_dies_mid_verification_is_inconclusive_not_not_reproduced(tmp_path):
    root = write_project(tmp_path / "die", TWO_SINKS)
    descriptor = make_descriptor("/die", line_of(TWO_SINKS, "DIES"), "pys1-" + "4" * 16)
    engine = make_engine(root, {"/die": make_route("/die")})
    result = engine.verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "inconclusive", (result.outcome, result.reason)
    assert "app-unreachable" in result.reason


def test_sanitised_app_that_answers_is_still_not_reproduced(tmp_path):
    root = write_project(tmp_path / "safe")
    descriptor = make_descriptor("/run_safe", line_of(SERVER_SOURCE, "SANITIZED"), "pys1-" + "5" * 16)
    engine = make_engine(root, {"/run_safe": make_route("/run_safe")})
    assert engine.verify([descriptor])[descriptor.finding_id].outcome == "not-reproduced"


# --------------------------------------------------------------------------------------------
# failure containment
# --------------------------------------------------------------------------------------------

def test_one_raising_verifier_does_not_discard_the_other_findings(tmp_path, monkeypatch):
    class Exploding(CommandVerifier):
        def evaluate(self, ctx):
            if ctx.plan.finding_id.endswith("6" * 16):
                raise RuntimeError("verifier bug")
            return super().evaluate(ctx)

    exploding = Exploding()
    monkeypatch.setattr(engine_module, "verifier_for", lambda descriptor: exploding)
    root = write_project(tmp_path / "boom")
    bad = make_descriptor("/run_safe", line_of(SERVER_SOURCE, "SANITIZED"), "pys1-" + "6" * 16)
    good = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "7" * 16)
    engine = make_engine(root, {"/run": make_route("/run"), "/run_safe": make_route("/run_safe")})
    results = engine.verify([bad, good])            # must not raise
    assert results[bad.finding_id].outcome == "inconclusive"
    assert "verifier-error" in results[bad.finding_id].reason and "RuntimeError" in results[bad.finding_id].reason
    assert results[good.finding_id].outcome == "verified"


def test_a_group_level_crash_is_contained_and_other_groups_survive(tmp_path, monkeypatch):
    root = write_project(tmp_path / "grp")
    d1 = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "8" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    monkeypatch.setattr(engine_module, "select_sandbox", lambda *a, **k: (_ for _ in ()).throw(ValueError("bad spec")))
    results = engine.verify([d1])
    assert results[d1.finding_id].outcome == "inconclusive" and "verifier-error" in results[d1.finding_id].reason


# --------------------------------------------------------------------------------------------
# the exploited app listens on loopback only (local runtime)
# --------------------------------------------------------------------------------------------

BIND_APP = r'''
import os, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        body = ("%s|%s" % (self.server.server_address[0], os.environ.get("PYSPECTOR_BIND_HOST"))).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

host = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("PYSPECTOR_BIND_HOST", "0.0.0.0")
ThreadingHTTPServer((host, int(sys.argv[1])), H).serve_forever()
'''


@pytest.mark.parametrize("command_tail", [["0.0.0.0"], []])
def test_local_runtime_never_binds_the_app_to_all_interfaces(tmp_path, command_tail):
    from pyspector.verify.models import RequestSpec
    from pyspector.verify.sandbox import LaunchSpec, LocalSandbox

    root = tmp_path / "bind"
    root.mkdir()
    (root / "srv.py").write_text(BIND_APP)
    (tmp_path / "work").mkdir()
    sandbox = LocalSandbox(python=sys.executable, install_deps=False, allow_unsafe=True,
                           work_root=str(tmp_path / "work"))
    launch = LaunchSpec(command=["python", "srv.py", "{port}"] + command_tail, health_path="/", health_timeout_s=20)
    with sandbox.prepare(root, launch) as prepared:
        with prepared.start() as app:
            body = app.request(RequestSpec(path="/")).body.decode()
    bound, env = body.split("|")
    assert bound == "127.0.0.1" and env == "127.0.0.1"


# --------------------------------------------------------------------------------------------
# cleanup on termination / stale sweeps
# --------------------------------------------------------------------------------------------

def test_sigterm_during_a_pipeline_run_unwinds_through_the_finally_blocks(tmp_path):
    import os
    import signal

    from pyspector.verify.pipeline import PipelineOptions, run_pipeline

    class Engine:
        def __init__(self):
            self.cleaned = False

        def verify(self, descriptors):
            try:
                os.kill(os.getpid(), signal.SIGTERM)       # a CI timeout / `kill` mid-verification
                raise AssertionError("SIGTERM was ignored")
            finally:
                self.cleaned = True

    engine = Engine()
    before = signal.getsignal(signal.SIGTERM)
    options = PipelineOptions(verify=True, engine_factory=lambda *a, **k: engine, use_recipes=False,
                              janitor=lambda vopts: None)
    descriptor = make_descriptor("/run", 1, "pys1-" + "9" * 16)
    with pytest.raises(SystemExit):
        run_pipeline(tmp_path, [], options, descriptors=[descriptor])
    assert engine.cleaned is True
    assert signal.getsignal(signal.SIGTERM) == before        # handler restored


def test_a_callers_sigterm_handler_is_not_replaced(tmp_path):
    import signal

    from pyspector.verify.pipeline import _terminate_as_exit

    seen = []
    original = signal.signal(signal.SIGTERM, lambda *a: seen.append(1))
    try:
        mine = signal.getsignal(signal.SIGTERM)
        with _terminate_as_exit():
            assert signal.getsignal(signal.SIGTERM) is mine
    finally:
        signal.signal(signal.SIGTERM, original)


def test_sweep_stale_workdirs_removes_old_pyspector_dirs_only(tmp_path):
    import os
    import time

    from pyspector.verify.sandbox import sweep_stale_workdirs

    old = tmp_path / "pyspector-local-old"
    fresh = tmp_path / "pyspector-local-fresh"
    other = tmp_path / "someone-elses"
    for d in (old, fresh, other):
        d.mkdir()
    long_ago = time.time() - 7 * 3600
    os.utime(old, (long_ago, long_ago))
    os.utime(other, (long_ago, long_ago))
    removed = sweep_stale_workdirs(tmp_root=str(tmp_path))
    assert removed == ["pyspector-local-old"]
    assert not old.exists() and fresh.exists() and other.exists()


# --------------------------------------------------------------------------------------------
# SQL differential: a nondeterministic response must not verify
# --------------------------------------------------------------------------------------------

def test_sql_differential_is_not_fooled_by_a_nondeterministic_response():
    import json
    import random

    from pyspector.verify.families.sql import SqlVerifier, reset_probe_cache
    from test_verify_families_sql import FakeRun, QUOTED, eval_ctx, jresp, make_ctx, descriptor

    import tempfile
    from pathlib import Path

    reset_probe_cache()
    tmp = Path(tempfile.mkdtemp())
    plan = SqlVerifier().build_plans(make_ctx(descriptor(), QUOTED, tmp_path=tmp))[0]
    rng = random.Random(5)

    def noisy(spec):                      # a SAFE app: 0-4 unrelated random rows on every response
        return jresp([{"id": i} for i in range(rng.randint(0, 4))])

    verified = 0
    for _ in range(40):
        reset_probe_cache()
        run = FakeRun(noisy)
        first = jresp([{"id": i} for i in range(4)])        # the exploit sample happened to look widened
        out = SqlVerifier().evaluate(eval_ctx(plan, run, first))
        if out.effect_observed and out.evidence.observed:
            verified += 1
    assert verified == 0


def test_sql_differential_still_verifies_a_stable_app(tmp_path):
    from pyspector.verify.families.sql import SqlVerifier, reset_probe_cache
    from test_verify_families_sql import FakeRun, QUOTED, descriptor, eval_ctx, jresp, make_ctx, users_handler

    reset_probe_cache()
    plan = SqlVerifier().build_plans(make_ctx(descriptor(), QUOTED, tmp_path=tmp_path))[0]
    rows = [{"id": 1}, {"id": 2}, {"id": 3}]
    out = SqlVerifier().evaluate(eval_ctx(plan, FakeRun(users_handler(rows, plan)), jresp(rows)))
    assert out.effect_observed and out.evidence.observed and out.inconclusive_reason is None


# --------------------------------------------------------------------------------------------
# ssrf: the negative control can actually fail
# --------------------------------------------------------------------------------------------

def test_ssrf_negative_control_fails_when_the_benign_request_calls_the_oracle():
    import time

    from pyspector.verify.families.ssrf import SsrfVerifier
    from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, RequestSpec, SinkTarget
    from test_verify_families_sql import FakeRun

    class Run(FakeRun):
        def __init__(self, hits):
            super().__init__(lambda spec: None)
            self.hits = hits

        def oracle_hits(self, token=None):
            return list(self.hits)

    control = ControlSpec(name="negative", kind="negative", request=RequestSpec(path="/f", query={"u": ["x"]}))
    plan = ExploitPlan(plan_id="p", finding_id="f", family="ssrf", verifier="ssrf", framework="fake",
                       sink=SinkTarget(sink_id="s", file="a.py", line=1, call="requests.get"),
                       request=RequestSpec(path="/f"), controls=[control],
                       oracle=OracleSpec(kind="oracle-callback",
                                         params={"tokens": ["tok1"], "controls": {"negative": {"tokens": []}}}))
    now = time.time()
    quiet = EvalContext(plan=plan, responses=[], run=Run([]), control=control, request_ts=now)
    assert SsrfVerifier().evaluate(quiet).effect_observed is False
    stray = EvalContext(plan=plan, responses=[], run=Run([{"token": "other", "ts": now + 0.1}]), control=control,
                        request_ts=now)
    assert SsrfVerifier().evaluate(stray).effect_observed is True


def test_seeded_runs_do_not_reuse_canaries_across_findings(tmp_path):
    root = write_project(tmp_path / "seed", TWO_SINKS)
    a = make_descriptor("/run", line_of(TWO_SINKS, "VULNERABLE"), "pys1-" + "a" * 16)
    b = make_descriptor("/run_safe", line_of(TWO_SINKS, "SANITIZED"), "pys1-" + "b" * 16)
    engine = make_engine(root, {"/run": make_route("/run"), "/run_safe": make_route("/run_safe")}, seed=1)
    results = engine.verify([a, b])
    assert results[a.finding_id].outcome == "verified"
    tokens_a = set(results[a.finding_id].plan.oracle.params["tokens"])
    assert results[b.finding_id].outcome == "not-reproduced"
    assert not any("already exists" in (att.error or "") for att in results[b.finding_id].attempts)
    assert tokens_a  # the first finding minted its own stream


def test_local_report_does_not_leak_host_paths(tmp_path):
    import json

    root = write_project(tmp_path / "priv")
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "c" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    result = engine.verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "verified"
    canary_dir = result.plan.oracle.params["canary_dir"]
    text = json.dumps(result.to_report_fields())
    assert canary_dir not in text and sys.executable not in text and "<canary-dir>" in text
    assert "python_version" in text


def test_copy_scrubs_more_secret_files(tmp_path):
    from pyspector.verify.sandbox.copytree import safe_copy_project

    src = tmp_path / "src"
    (src / ".streamlit").mkdir(parents=True)
    for name in (".envrc", "secrets.toml", ".streamlit/secrets.toml", "api.secret", ".vault-token", "app.py"):
        (src / name).write_text("x")
    dest = tmp_path / "dest"
    manifest = safe_copy_project(src, dest)
    assert sorted(manifest.files) == ["app.py"]


# --------------------------------------------------------------------------------------------
# controls-preserved compares behaviour, not only the status
# --------------------------------------------------------------------------------------------

def _prove(tmp_path, new_source):
    from pyspector.fix.engine import FixProposal
    from pyspector.fix.proof import prove_fix
    from pyspector.fix.tests_runner import TestOutcome

    root = write_project(tmp_path / "orig")
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "a" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    result = engine.verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "verified", result.reason

    class _Tests:
        def run(self, tree, files):
            return TestOutcome(ran=True, passed=True, command="fake", summary="ok")

    original = (root / "server.py").read_bytes()
    proposal = FixProposal(finding_id=descriptor.finding_id, operator="manual", params={}, edits=[],
                           diff="--- a/server.py\n+++ b/server.py\n@@ -1 +1 @@\n-x\n+y\n",
                           file="server.py", files=["server.py"], originals={"server.py": original},
                           new_contents={"server.py": new_source.encode()})
    return prove_fix(root, descriptor, result, proposal, EngineExploitRunner(engine), _Tests())


def test_a_fix_that_changes_the_legitimate_response_is_regressed(tmp_path):
    quoted = SERVER_SOURCE.replace('os.system("ping -c 1 " + host)                        # VULNERABLE',
                                   'os.system("ping -c 1 " + shlex.quote(host))')
    hardcoded = quoted.replace('''            return self._send(200, b"done")
        if u.path == "/run_safe":''', '''            return self._send(200, b"access denied")
        if u.path == "/run_safe":''')
    assert hardcoded != quoted
    fix = _prove(tmp_path / "bad", hardcoded)
    assert fix.outcome == "regressed" and "legitimate control" in fix.reason, (fix.outcome, fix.reason)


def test_a_behaviour_preserving_fix_is_still_proven(tmp_path):
    quoted = SERVER_SOURCE.replace('os.system("ping -c 1 " + host)                        # VULNERABLE',
                                   'os.system("ping -c 1 " + shlex.quote(host))')
    fix = _prove(tmp_path / "good", quoted)
    assert fix.outcome == "proven", (fix.outcome, fix.reason)


def test_exec_attribution_credits_events_whose_user_frame_is_the_planned_line():
    """``await asyncio.create_subprocess_shell(...)`` runs its Popen after the wrapper returned (``in_sink`` is
    unset); the user frame of the audit event is still the planned line, so it is attributable."""
    from pyspector.verify.instrument.events import exec_attribution
    from pyspector.verify.models import SinkTarget

    sink = SinkTarget(sink_id="s1", file="app.py", line=38, call="asyncio.create_subprocess_shell")
    token = "pysabc123def4567"
    at_line = {"kind": "audit", "event": "subprocess.Popen", "file": "app.py", "line": 38, "ts": 5.0,
               "canaries": [token], "in_sink": None, "stack": ["app.py:38"]}
    elsewhere = {"kind": "audit", "event": "os.system", "file": "app.py", "line": 50, "ts": 5.1,
                 "canaries": [token], "in_sink": None, "stack": ["app.py:50"]}
    inside, outside = exec_attribution([at_line, elsewhere], sink, token, after_ts=1.0)
    assert inside == [at_line] and outside == [elsewhere]


def test_stable_legitimate_response_is_opt_in_per_family():
    from pyspector.verify.families.base import all_verifiers

    stable = {v.id for v in all_verifiers() if v.legitimate_response_stable}
    assert {"command", "path"} <= stable
    assert not ({"ssrf", "redirect", "password"} & stable)      # their benign input is legitimately rejected/echoed
