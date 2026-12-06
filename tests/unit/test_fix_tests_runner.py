"""tests_runner on tiny projects: pytest / unittest / Django detection / none, compile checks,
timeouts, scrubbed environment and the host-execution guard."""
from __future__ import annotations

import os
import sys

import pytest

from pyspector.fix import tests_runner
from pyspector.fix.tests_runner import (
    ExecResult,
    HostExecutor,
    TestOutcome,
    TestRunnerProtocol,
    TestsRunner,
    compile_check,
    has_pytest_config,
)
from test_fix_support import write_project

APP = "def double(x):\n    return x * 2\n"
HOST = HostExecutor(allow_host=True)


def runner(**kw):
    return TestsRunner(HOST, timeout_s=kw.pop("timeout_s", 120), **kw)


class NoPytest:
    """An executor that reports pytest as unavailable (to exercise the unittest path)."""

    def run(self, argv, cwd, env, timeout_s):
        if list(argv)[-2:] == ["-c", "import pytest"]:
            return ExecResult(1, "No module named pytest")
        return HOST.run(argv, cwd, env, timeout_s)


def test_pytest_project_passes(tmp_path):
    write_project(tmp_path, {
        "app.py": APP,
        "tests/test_app.py": "import sys\nsys.path.insert(0, '.')\nfrom app import double\n\ndef test_double():\n    assert double(2) == 4\n",
    })
    out = runner().run(tmp_path, ["app.py"])
    assert out.framework == "pytest" and out.passed is True and out.ran and not out.no_tests
    assert out.compile_ok and "pytest" in out.command and "passed" in out.summary
    assert not out.blocks and isinstance(runner(), TestRunnerProtocol)


def test_pytest_project_failing_blocks(tmp_path):
    write_project(tmp_path, {
        "app.py": "def double(x):\n    return x * 3\n",
        "tests/test_app.py": "import sys\nsys.path.insert(0, '.')\nfrom app import double\n\ndef test_double():\n    assert double(2) == 4\n",
    })
    out = runner().run(tmp_path, ["app.py"])
    assert out.passed is False and out.blocks and out.framework == "pytest" and "failed" in out.summary


def test_unittest_project_when_pytest_is_unavailable(tmp_path):
    write_project(tmp_path, {
        "app.py": APP,
        "tests/test_app.py": ("import unittest\nfrom app import double\n\n\nclass T(unittest.TestCase):\n"
                              "    def test_double(self):\n        self.assertEqual(double(2), 4)\n"),
    })
    r = TestsRunner(NoPytest(), timeout_s=120)
    assert r.detect(tmp_path).framework == "unittest"
    out = r.run(tmp_path, ["app.py"])
    assert out.framework == "unittest" and out.passed is True and not out.no_tests
    (tmp_path / "tests" / "test_app.py").write_text(
        "import unittest\nfrom app import double\n\n\nclass T(unittest.TestCase):\n"
        "    def test_double(self):\n        self.assertEqual(double(2), 5)\n")
    bad = r.run(tmp_path, ["app.py"])
    assert bad.passed is False and bad.blocks


def test_unittest_flat_layout(tmp_path):
    write_project(tmp_path, {
        "app.py": APP,
        "test_flat.py": ("import unittest\nimport app\n\n\nclass T(unittest.TestCase):\n"
                         "    def test_x(self):\n        self.assertEqual(app.double(1), 2)\n"),
    })
    r = TestsRunner(NoPytest(), timeout_s=120)
    plan = r.detect(tmp_path)
    assert plan.framework == "unittest" and plan.argv[-1] == "."
    assert r.run(tmp_path, ["app.py"]).passed is True


def test_no_tests_never_blocks_but_records_it(tmp_path):
    write_project(tmp_path, {"app.py": APP, "README.md": "hello\n"})
    out = runner().run(tmp_path, ["app.py"])
    assert out.no_tests and out.passed is None and out.ran and out.compile_ok and not out.blocks
    assert out.framework == "compileall" and "compileall" in out.command


def test_no_python_files_modified_and_no_tests(tmp_path):
    write_project(tmp_path, {"data.txt": "x"})
    out = runner().run(tmp_path, ["data.txt"])
    assert out.no_tests and out.passed is None and not out.blocks


def test_syntax_error_in_modified_file_blocks_even_without_tests(tmp_path):
    write_project(tmp_path, {"app.py": "def broken(:\n    pass\n"})
    out = runner().run(tmp_path, ["app.py"])
    assert out.passed is False and not out.compile_ok and out.blocks
    assert out.compile_errors and out.compile_errors[0].startswith("app.py:1")
    assert out.framework == "compile" and "syntax error" in out.summary


def test_syntax_error_blocks_before_tests_run(tmp_path):
    write_project(tmp_path, {
        "app.py": "def broken(:\n",
        "tests/test_app.py": "def test_ok():\n    assert True\n",
    })
    out = runner().run(tmp_path, ["app.py"])
    assert out.framework == "compile" and out.passed is False


def test_compile_check_helper(tmp_path):
    write_project(tmp_path, {"ok.py": "x = 1\n", "bad.py": "x = (\n", "notes.txt": "((("})
    assert compile_check(tmp_path, ["ok.py", "notes.txt"]) == []
    errs = compile_check(tmp_path, ["bad.py", "gone.py"])
    assert len(errs) == 2 and errs[0].startswith("bad.py:") and "cannot read" in errs[1]
    (tmp_path / "enc.py").write_bytes(b"# -*- coding: utf-8 -*-\nx = '\xff'\n")
    assert compile_check(tmp_path, ["enc.py"])


def test_pytest_collecting_nothing_is_no_tests(tmp_path):
    write_project(tmp_path, {"app.py": APP, "pytest.ini": "[pytest]\n", "tests/helper.py": "X = 1\n"})
    out = runner().run(tmp_path, ["app.py"])
    assert out.framework == "pytest" and out.no_tests and out.passed is None and not out.blocks


def test_unittest_running_zero_tests_is_no_tests(tmp_path):
    write_project(tmp_path, {"app.py": APP, "test_empty.py": "X = 1\n"})
    out = TestsRunner(NoPytest(), timeout_s=120).run(tmp_path, ["app.py"])
    assert out.no_tests and out.passed is None


def test_timeout_is_reported_not_swallowed(tmp_path):
    write_project(tmp_path, {
        "app.py": APP,
        "tests/test_slow.py": "import time\n\ndef test_slow():\n    time.sleep(30)\n",
    })
    out = runner(timeout_s=2).run(tmp_path, ["app.py"])
    assert out.timed_out and out.passed is False and out.blocks and "timed out" in out.summary


def test_django_project_is_detected(tmp_path):
    write_project(tmp_path, {
        "manage.py": "import django\nif __name__ == '__main__':\n    pass\n",
        "polls/__init__.py": "",
        "polls/tests.py": "from django.test import TestCase\n",
    })
    plan = TestsRunner(NoPytest()).detect(tmp_path)
    assert plan.framework == "django" and plan.argv[-3:] == ("manage.py", "test", "--noinput")[-3:] \
        and "test" in plan.argv
    write_project(tmp_path, {"pytest.ini": "[pytest]\nDJANGO_SETTINGS_MODULE = x\n"})
    assert runner().detect(tmp_path).framework == "pytest"       # pytest config wins over manage.py test


def test_pytest_config_detection(tmp_path):
    assert not has_pytest_config(tmp_path)
    for name, body in (("pytest.ini", ""), ("tox.ini", "[pytest]\n"), ("setup.cfg", "[tool:pytest]\n"),
                       ("pyproject.toml", "[tool.pytest.ini_options]\n"), ("conftest.py", "")):
        d = tmp_path / name.replace(".", "_")
        write_project(d, {name: body})
        assert has_pytest_config(d), name
    other = tmp_path / "o"
    write_project(other, {"tox.ini": "[tox]\n", "pyproject.toml": "[tool.black]\n"})
    assert not has_pytest_config(other)


def test_virtualenvs_and_vcs_dirs_do_not_count_as_tests(tmp_path):
    write_project(tmp_path, {"app.py": APP, "venv/lib/test_vendor.py": "def test_x(): pass\n",
                             "venv/pyvenv.cfg": "", ".git/test_hook.py": "x", "node_modules/test_a.py": "x"})
    assert runner().detect(tmp_path).framework == "compileall"


def test_environment_is_scrubbed(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_not_a_real_token")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "nope")
    write_project(tmp_path, {
        "app.py": APP,
        "tests/test_env.py": ("import os\n\ndef test_no_secrets():\n"
                              "    assert 'GITHUB_TOKEN' not in os.environ\n"
                              "    assert 'AWS_SECRET_ACCESS_KEY' not in os.environ\n"
                              "    assert 'pyspector-home-' in os.environ['HOME']\n"),
    })
    out = runner().run(tmp_path, ["app.py"])
    assert out.passed is True, out.summary
    env = tests_runner.scrubbed_env("/h")
    assert set(env) >= {"PATH", "HOME"} and "GITHUB_TOKEN" not in env and env["HOME"] == "/h"


def test_host_executor_refuses_outside_a_disposable_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(tests_runner, "disposable_environment", lambda: False)
    with pytest.raises(PermissionError, match="disposable"):
        HostExecutor().run([sys.executable, "-c", "print(1)"], tmp_path, {}, 10)
    assert HostExecutor(allow_host=True).run([sys.executable, "-c", "print(1)"], tmp_path, {"PATH": os.environ["PATH"]},
                                             10).output.strip() == "1"
    monkeypatch.setattr(tests_runner, "disposable_environment", lambda: True)
    assert HostExecutor().run([sys.executable, "-c", "print(2)"], tmp_path, {"PATH": os.environ["PATH"]},
                              10).returncode == 0


def test_default_runner_uses_guarded_host_executor(monkeypatch, tmp_path):
    monkeypatch.setattr(tests_runner, "disposable_environment", lambda: False)
    write_project(tmp_path, {"app.py": APP})
    with pytest.raises(PermissionError):
        TestsRunner().run(tmp_path, ["app.py"])


def test_host_executor_reports_missing_program_and_caps_output(tmp_path):
    res = HOST.run(["definitely-not-a-program-xyz"], tmp_path, {"PATH": ""}, 5)
    assert res.returncode is None and "cannot start" in res.output
    big = HOST.run([sys.executable, "-c", "print('x' * 500000)"], tmp_path, {"PATH": os.environ["PATH"]}, 30)
    assert len(big.output) <= 64 * 1024 and big.returncode == 0


def test_outcome_blocks_semantics():
    assert not TestOutcome(ran=True, passed=None, no_tests=True).blocks
    assert not TestOutcome(ran=True, passed=True).blocks
    assert TestOutcome(ran=True, passed=False).blocks
    assert TestOutcome(ran=True, passed=None, timed_out=True).blocks
    assert TestOutcome(ran=True, passed=None, compile_ok=False).blocks
