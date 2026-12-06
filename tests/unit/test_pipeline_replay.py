"""The ``engine.replay`` additions the fix proof depends on: controls are evaluated and the raw oracle effect is
reported even when the exploit no longer reaches the planned (instrumented) sink - real local sandbox, stdlib app."""
from __future__ import annotations

import pytest

from pyspector.fix.proof import controls_error
from pyspector.verify.engine import ReplayOutcome
from pyspector.verify.pipeline import EngineExploitRunner
from test_verify_engine_command import SERVER_SOURCE, line_of, make_descriptor, make_engine, make_route, write_project

pytestmark = pytest.mark.usefixtures("disposable")


@pytest.fixture()
def disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


@pytest.fixture()
def verified(tmp_path):
    root = write_project(tmp_path / "orig")
    line = line_of(SERVER_SOURCE, "VULNERABLE")
    descriptor = make_descriptor("/run", line, "pys1-" + "c" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    result = engine.verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "verified"
    return engine, descriptor, result.plan


def test_replay_on_the_vulnerable_tree_reports_effect_sink_and_controls(tmp_path, verified):
    engine, descriptor, plan = verified
    outcome = engine.replay(write_project(tmp_path / "same"), plan, descriptor)
    assert isinstance(outcome, ReplayOutcome)
    assert outcome.effect_observed and outcome.oracle_effect and outcome.sink_observed
    assert {c.name for c in outcome.controls} == {c.name for c in plan.controls}
    got = EngineExploitRunner(engine).run(write_project(tmp_path / "same2"), plan, descriptor)
    assert got.effect_observed and got.sink_observed and controls_error(got, plan) is None


def test_replay_on_a_fixed_tree_evaluates_the_controls_and_sees_no_effect(tmp_path, verified):
    engine, descriptor, plan = verified
    fixed = write_project(tmp_path / "fixed", SERVER_SOURCE.replace('os.system("ping -c 1 " + host)                        # VULNERABLE',
                                                                    'os.system("ping -c 1 " + __import__("shlex").quote(host))'))
    outcome = engine.replay(fixed, plan, descriptor)
    assert outcome.outcome == "not-reproduced" and not outcome.effect_observed and not outcome.oracle_effect
    assert {c.name for c in outcome.controls} == {c.name for c in plan.controls}
    assert all(c.passed for c in outcome.controls)
    got = EngineExploitRunner(engine).run(fixed, plan, descriptor)
    assert not got.effect_observed and controls_error(got, plan) is None


def test_a_moved_sink_is_not_mistaken_for_a_fix(tmp_path, verified):
    """The dangerous call still runs, but at another line: the planned sink is never observed, yet the effect
    happens - the proof must see the *effect* and refuse to call the exploit blocked."""
    engine, descriptor, plan = verified
    shifted = write_project(tmp_path / "shifted", "# a\n# b\n# c\n" + SERVER_SOURCE)
    outcome = engine.replay(shifted, plan, descriptor)
    assert outcome.oracle_effect is True and outcome.effect_observed is False and outcome.sink_observed is False
    got = EngineExploitRunner(engine).run(shifted, plan, descriptor)
    assert got.effect_observed is True


def test_engine_pushes_minted_canaries_into_the_running_app(tmp_path, monkeypatch):
    """``verify`` and ``replay`` both hand every minted token to ``RunningApp.push_canaries`` before the exploit
    request (required by sandboxes whose probe plan is baked into the image)."""
    from pyspector.verify.sandbox.local import LocalRunningApp

    pushed = []
    original = LocalRunningApp.push_canaries

    def spy(self, tokens):
        pushed.append(list(tokens))
        return original(self, tokens)

    monkeypatch.setattr(LocalRunningApp, "push_canaries", spy)
    root = write_project(tmp_path / "pushproj")
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "d" * 16)
    engine = make_engine(root, {"/run": make_route("/run")})
    result = engine.verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "verified" and pushed and pushed[0]
    assert all(token.startswith("pys") for token in pushed[0])
    count = len(pushed)
    engine.replay(write_project(tmp_path / "pushproj2"), result.plan, descriptor)
    assert len(pushed) == count + 1 and pushed[-1]
