"""Suite-wide guard: no test reaches a real model.

The online pipeline turns the AI lanes and the peer review on whenever the ``claude`` CLI is installed, so a test
that drives it on a developer machine would otherwise call Claude for real (cost, network, nondeterminism).  The
CLI's process runner is replaced by one that refuses; tests that exercise the client inject their own runner.
"""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_real_model_calls(monkeypatch):
    from pyspector.llm import claude

    def refuse(argv, prompt, env, cwd, timeout_s):
        raise OSError("real model calls are disabled in the test suite")

    monkeypatch.setattr(claude, "_run", refuse)
    claude.reset_gate()
    yield
    claude.reset_gate()
