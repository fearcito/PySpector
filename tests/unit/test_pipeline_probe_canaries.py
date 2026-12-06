"""Live canary delivery to the in-app probe for sandboxes whose ``plan.json`` is baked into a read-only image
(Docker): the probe's overlay file, the container-side push and the engine hook."""
from __future__ import annotations

import json
from typing import Any, List

import pytest

from pyspector.verify.instrument import _probe_runtime as probe
from pyspector.verify.sandbox import docker as docker_mod
from pyspector.verify.sandbox.base import LaunchSpec, RunningApp
from pyspector.verify.sandbox.limits import ResourceLimits
from pyspector.verify.sandbox.network import CliResult
from pyspector.telemetry import NullEventLog


@pytest.fixture()
def plan_files(tmp_path, monkeypatch):
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"canaries": ["baked-token"], "root": "/app"}), encoding="utf-8")
    overlay = tmp_path / "canaries.json"
    monkeypatch.setenv("PYSPECTOR_PROBE_PLAN", str(plan))
    monkeypatch.delenv("PYSPECTOR_PROBE_CANARIES", raising=False)
    return plan, overlay


def test_probe_without_overlay_sees_only_the_plan_tokens(plan_files):
    state = probe._Plan()
    assert state.tokens()[0] == ("baked-token",)


def test_probe_merges_live_overlay_tokens_and_follows_updates(plan_files, monkeypatch):
    plan, overlay = plan_files
    monkeypatch.setenv("PYSPECTOR_PROBE_CANARIES", str(overlay))
    state = probe._Plan()
    assert state.tokens()[0] == ("baked-token",)                         # overlay not written yet: harmless
    overlay.write_text(json.dumps(["live-1", "baked-token"]), encoding="utf-8")
    tokens, raw = state.tokens()
    assert tokens == ("baked-token", "live-1") and raw == (b"baked-token", b"live-1")      # merged, de-duplicated
    overlay.write_text(json.dumps(["live-1", "live-22"]), encoding="utf-8")
    assert state.tokens()[0] == ("baked-token", "live-1", "live-22")
    plan.write_text(json.dumps({"canaries": ["other"], "root": "/app"}), encoding="utf-8")   # plan change still counts
    assert state.tokens()[0] == ("other", "live-1", "live-22")


def test_probe_ignores_a_corrupt_overlay_and_a_non_list(plan_files, monkeypatch):
    _, overlay = plan_files
    monkeypatch.setenv("PYSPECTOR_PROBE_CANARIES", str(overlay))
    state = probe._Plan()
    overlay.write_text("{not json", encoding="utf-8")
    assert state.tokens()[0] == ("baked-token",)
    overlay.write_text(json.dumps({"x": 1}), encoding="utf-8")
    assert state.tokens()[0] == ("baked-token",)


def test_probe_drops_overlay_tokens_when_the_variable_goes_away(plan_files, monkeypatch):
    _, overlay = plan_files
    overlay.write_text(json.dumps(["live-1"]), encoding="utf-8")
    monkeypatch.setenv("PYSPECTOR_PROBE_CANARIES", str(overlay))
    state = probe._Plan()
    assert "live-1" in state.tokens()[0]
    monkeypatch.delenv("PYSPECTOR_PROBE_CANARIES")
    assert state.tokens()[0] == ("baked-token",)


def test_probe_detects_a_canary_delivered_only_through_the_overlay(plan_files, monkeypatch):
    _, overlay = plan_files
    monkeypatch.setenv("PYSPECTOR_PROBE_CANARIES", str(overlay))
    overlay.write_text(json.dumps(["pysLIVE0123456789"]), encoding="utf-8")
    state = probe._Plan()
    toks, tokb = state.tokens()
    found: List[str] = []
    probe._scan("echo x > /c/pysLIVE0123456789.txt", toks, tokb, found, probe._Budget(), 0)
    assert found == ["pysLIVE0123456789"]
    clean: List[str] = []
    probe._scan("echo benign", toks, tokb, clean, probe._Budget(), 0)
    assert clean == []


def test_docker_app_environment_names_the_overlay_file():
    env = docker_mod.app_environment(LaunchSpec(command=["python", "x.py"]), "abcd1234", {"PYSPECTOR_PROBE_PLAN": "/p"}, True)
    assert env["PYSPECTOR_PROBE_CANARIES"] == docker_mod.PROBE_CANARIES_FILE
    assert docker_mod.PROBE_CANARIES_FILE.startswith(docker_mod.OUT_DIR + "/")        # the writable tmpfs
    plain = docker_mod.app_environment(LaunchSpec(command=["python", "x.py"]), "abcd1234", {}, False)
    assert "PYSPECTOR_PROBE_CANARIES" not in plain


class FakeCLI:
    def __init__(self, returncode: int = 0) -> None:
        self.calls: List[Any] = []
        self.returncode = returncode

    def run(self, args, *, timeout=60.0, input=None, check=True):
        self.calls.append((list(args), input))
        return CliResult(self.returncode, b"", b"boom" if self.returncode else b"")


def make_app(cli: FakeCLI) -> "docker_mod.DockerRunningApp":
    return docker_mod.DockerRunningApp(cli, "abcd1234", LaunchSpec(command=["python", "x.py"]), ResourceLimits(),
                                       NullEventLog())


def test_docker_push_canaries_writes_the_overlay_inside_the_container():
    cli = FakeCLI()
    make_app(cli).push_canaries(["t1", "", "t2"])
    args, payload = cli.calls[0]
    assert args[:4] == ["exec", "-i", "pyspector-app-abcd1234", "python"] and args[4] == "-c"
    assert docker_mod.PROBE_CANARIES_FILE in args[5] and "os.replace" in args[5]       # atomic replace
    assert json.loads(payload.decode()) == ["t1", "t2"]


def test_docker_push_canaries_failure_is_loud():
    with pytest.raises(RuntimeError, match="cannot push canaries"):
        make_app(FakeCLI(returncode=1)).push_canaries(["t1"])


def test_default_push_canaries_is_a_noop():
    assert RunningApp.push_canaries(object(), ["t"]) is None          # type: ignore[arg-type]
