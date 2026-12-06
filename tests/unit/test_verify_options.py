"""Tests for ``pyspector.verify.options.VerifyOptions``: defaults, validation, precedence."""
from __future__ import annotations

import pytest

from pyspector.verify.options import VerifyOptions, VerifyOptionsError
from pyspector.verify.sandbox.limits import ResourceLimits


def test_defaults():
    o = VerifyOptions()
    assert o.mode == "strict"
    assert o.runtime == "auto"
    assert o.max_attempts == 4
    assert o.strict is True
    assert isinstance(o.limits, ResourceLimits)
    assert o.events is not None


def test_invalid_mode_and_runtime_raise():
    with pytest.raises(VerifyOptionsError):
        VerifyOptions(mode="loose")
    with pytest.raises(VerifyOptionsError):
        VerifyOptions(runtime="remote")


def test_invalid_numeric_raises():
    with pytest.raises(VerifyOptionsError):
        VerifyOptions(max_attempts=0)
    with pytest.raises(VerifyOptionsError):
        VerifyOptions(max_attempts=2.5)
    with pytest.raises(VerifyOptionsError):
        VerifyOptions(exploit_timeout_s=-1)
    with pytest.raises(VerifyOptionsError):
        VerifyOptions(concurrency="x")


def test_with_returns_validated_copy():
    o = VerifyOptions()
    o2 = o.with_(mode="lenient")
    assert o2.mode == "lenient"
    assert o.mode == "strict"
    with pytest.raises(VerifyOptionsError):
        o.with_(mode="bogus")


def test_to_dict_is_json_compatible_and_hides_recipes():
    import json

    o = VerifyOptions(seed=7)
    data = o.to_dict()
    json.dumps(data)   # must not raise
    assert data["seed"] == 7
    assert data["recipes"] is False
    assert "limits" in data and data["limits"]["cpus"] == 1.0


# -- from_cli / from_env -----------------------------------------------------------------

def test_from_cli_basic_mapping():
    o = VerifyOptions.from_cli(verify="lenient", verify_timeout=30, verify_concurrency=3,
                               docker_cpus=2, docker_memory=2048, pids_limit=64,
                               allow_incomplete="yes", env={})
    assert o.mode == "lenient"
    assert o.exploit_timeout_s == 30.0
    assert o.concurrency == 3
    assert o.limits.cpus == 2.0
    assert o.limits.memory_mb == 2048
    assert o.limits.pids == 64
    assert o.allow_incomplete is True


def test_from_cli_local_flag_sets_runtime():
    o = VerifyOptions.from_cli(local=True, env={})
    assert o.runtime == "local"


def test_from_cli_no_recipes_clears_recipes():
    class Book:
        def exploit_hints(self, *a, **k):
            return []

        def record_outcome(self, *a, **k):
            pass

    o = VerifyOptions.from_cli(recipes=Book(), env={})
    assert o.recipes is not None
    o2 = VerifyOptions.from_cli(recipes=Book(), no_recipes=True, env={})
    assert o2.recipes is None


def test_from_cli_unknown_key_raises_typeerror():
    with pytest.raises(TypeError):
        VerifyOptions.from_cli(bogus_option=1, env={})


def test_from_cli_rejects_bad_limits_instance():
    with pytest.raises(VerifyOptionsError):
        VerifyOptions.from_cli(limits="not-a-limits-object", env={})


def test_env_defaults_are_picked_up_and_kwargs_win():
    env = {
        "PYSPECTOR_VERIFY_MODE": "lenient",
        "PYSPECTOR_VERIFY_RUNTIME": "local",
        "PYSPECTOR_VERIFY_TIMEOUT": "45",
        "PYSPECTOR_VERIFY_CONCURRENCY": "2",
        "PYSPECTOR_VERIFY_MAX_ATTEMPTS": "6",
        "PYSPECTOR_VERIFY_ALLOW_INCOMPLETE": "true",
        "PYSPECTOR_VERIFY_SEED": "11",
    }
    o = VerifyOptions.from_env(env=env)
    assert o.mode == "lenient"
    assert o.runtime == "local"
    assert o.exploit_timeout_s == 45.0
    assert o.concurrency == 2
    assert o.max_attempts == 6
    assert o.allow_incomplete is True
    assert o.seed == 11

    # explicit kwarg beats the environment
    o2 = VerifyOptions.from_cli(mode="strict", env=env)
    assert o2.mode == "strict"
    assert o2.runtime == "local"   # still from env


def test_empty_env_value_does_not_override_default():
    o = VerifyOptions.from_env(env={"PYSPECTOR_VERIFY_MODE": ""})
    assert o.mode == "strict"


def test_from_cli_build_start_request_timeout_aliases():
    o = VerifyOptions.from_cli(build_timeout=120, start_timeout=30, request_timeout=5, env={})
    assert o.limits.build_timeout_s == 120
    assert o.limits.start_timeout_s == 30
    assert o.limits.request_timeout_s == 5
