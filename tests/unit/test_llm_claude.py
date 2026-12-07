"""The locked-down claude CLI client: argv, environment, reply decoding, usage-limit and budget gates."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone

import pytest

from pyspector.llm import claude
from pyspector.llm.claude import (
    GATE, ClaudeCLI, LLMError, LLMUnavailable, child_environment, decode_json_reply, reset_gate, usage_limit_reset,
)


@pytest.fixture(autouse=True)
def _gate():
    reset_gate()
    yield
    reset_gate()


def _envelope(result, **extra):
    data = {"type": "result", "is_error": False, "result": result, "total_cost_usd": 0.01, "session_id": "s1"}
    data.update(extra)
    return json.dumps(data)


class Runner:
    def __init__(self, *outputs):
        self.outputs = list(outputs)
        self.calls = []

    def __call__(self, argv, prompt, env, cwd, timeout_s):
        self.calls.append({"argv": argv, "prompt": prompt, "env": env, "cwd": cwd, "timeout": timeout_s})
        out = self.outputs.pop(0)
        if isinstance(out, Exception):
            raise out
        rc, stdout, stderr = out if isinstance(out, tuple) else (0, out, "")
        return subprocess.CompletedProcess(argv, rc, stdout, stderr)


def test_lockdown_argv_prompt_on_stdin_and_reply_decoded():
    runner = Runner(_envelope('```json\n{"plans": []}\n```'))
    reply = ClaudeCLI(runner=runner, env={}).ask_json("PROMPT", model="m1", timeout_s=7, system="SYS")
    assert reply.value == {"plans": []} and reply.model == "m1" and reply.cost_usd == 0.01
    call = runner.calls[0]
    argv = call["argv"]
    assert argv[:4] == ["claude", "-p", "--model", "m1"]
    for flag in ("--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
        assert flag in argv
    assert argv[argv.index("--tools") + 1] == "" and argv[argv.index("--allowedTools") + 1] == ""
    assert argv[argv.index("--permission-mode") + 1] == "dontAsk"
    assert argv[argv.index("--setting-sources") + 1] == ""
    assert argv[argv.index("--system-prompt") + 1] == "SYS"
    assert call["prompt"] == "PROMPT" and "PROMPT" not in argv and call["timeout"] == 7


def test_environment_maps_llm_variables_or_strips_stale_anthropic_ones():
    env = child_environment({"PATH": "/bin", "ANTHROPIC_API_KEY": "stale", "ANTHROPIC_MODEL": "x"})
    assert env == {"PATH": "/bin"}
    env = child_environment({"PATH": "/bin", "ANTHROPIC_API_KEY": "stale", "LLM_API_KEY": "k",
                             "LLM_BASE_URL": "https://llm.example"})
    assert env["ANTHROPIC_API_KEY"] == env["ANTHROPIC_AUTH_TOKEN"] == "k"
    assert env["ANTHROPIC_BASE_URL"] == "https://llm.example" and not any(k.startswith("LLM_") for k in env)


def test_decode_json_reply():
    assert decode_json_reply('Sure: {"a": 1} trailing') == {"a": 1}
    assert decode_json_reply('[1, 2]') == [1, 2]
    with pytest.raises(LLMError):
        decode_json_reply("no json here")


def test_usage_limit_pauses_every_caller_until_reset():
    runner = Runner(_envelope("You've hit your limit · resets 3pm", is_error=True), _envelope("{}"))
    cli = ClaudeCLI(runner=runner, env={})
    with pytest.raises(LLMUnavailable):
        cli.ask_json("p")
    with pytest.raises(LLMUnavailable):
        cli.ask_json("p")                       # gated: the CLI is not run again
    assert len(runner.calls) == 1 and GATE.paused_until > 0


def test_usage_limit_reset_time():
    now = datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc)
    at = usage_limit_reset("usage limit reached, resets 3pm", now)
    assert datetime.fromtimestamp(at, timezone.utc) == datetime(2026, 12, 6, 15, 1, tzinfo=timezone.utc)
    assert usage_limit_reset("usage limit reached", now) == now.timestamp() + 5 * 3600
    assert usage_limit_reset("some other failure", now) is None


def test_budget_exhausted_disables_model_calls():
    runner = Runner((1, "", "API Error: 402 budget"), _envelope("{}"))
    cli = ClaudeCLI(runner=runner, env={})
    with pytest.raises(LLMUnavailable, match="budget"):
        cli.ask_json("p")
    with pytest.raises(LLMUnavailable, match="budget"):
        cli.ask_json("p")
    assert len(runner.calls) == 1


def test_other_failures_raise_llm_error_without_gating():
    runner = Runner(_envelope("Invalid API key", is_error=True, api_error_status=401), _envelope('{"ok": 1}'))
    cli = ClaudeCLI(runner=runner, env={})
    with pytest.raises(LLMError) as exc:
        cli.ask_json("p")
    assert not isinstance(exc.value, LLMUnavailable)
    assert cli.ask_json("p").value == {"ok": 1}


def test_oversized_prompt_is_refused_before_running(monkeypatch):
    runner = Runner(_envelope("{}"))
    monkeypatch.setattr(claude, "MAX_PROMPT_CHARS", 10)
    with pytest.raises(LLMError):
        ClaudeCLI(runner=runner, env={}).ask_json("x" * 11)
    assert not runner.calls
