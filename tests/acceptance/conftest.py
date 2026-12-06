"""Session fixtures of the PLAN acceptance suite.

* registers the ``acceptance_slow`` marker (heavy checks: they RUN BY DEFAULT; deselect with
  ``-m "not acceptance_slow"`` for a quick pass);
* declares the environment disposable (the local sandbox runs the fixture apps; nothing leaves loopback) and keeps
  the run offline (``get_startup_note`` would fetch a joke over HTTP);
* provides one shared workspace and a tiny memo so expensive scans run once per session.

Nothing here weakens a check: the fixtures only prepare inputs.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, Dict

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))   # acceptance_support (flat layout, like tests/unit)


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "acceptance_slow: heavy PLAN acceptance check (real scans, holdout experiment, test-suite "
                   "subprocess); runs by default, see docs/online/ACCEPTANCE.md for the runtimes")


@pytest.fixture(scope="session", autouse=True)
def acceptance_env(tmp_path_factory):
    import tempfile

    import pyspector.cli as cli_module

    mp = pytest.MonkeyPatch()
    # A private scratch root for every ``pyspector-verify-*`` / ``pyspector-probe-*`` directory of the sandboxes (and
    # of the child processes): concurrent runs on the same machine share the system temp directory, and anything
    # that tidies it (another test run, a janitor, a developer) would otherwise delete the probe plan of a running
    # verification mid-flight.
    scratch = tmp_path_factory.mktemp("accscratch")
    mp.setenv("TMPDIR", str(scratch))
    mp.setattr(tempfile, "tempdir", str(scratch))
    mp.setenv("PYSPECTOR_DISPOSABLE", "1")
    mp.setenv("PYSPECTOR_VERIFY_INSTALL_DEPS", "0")         # this interpreter's frameworks: no network, no venv build
    mp.setenv("PYSPECTOR_VERIFY_ORACLE_WAIT", "1.5")
    mp.delenv("GITHUB_TOKEN", raising=False)
    mp.delenv("GH_TOKEN", raising=False)
    mp.setattr(cli_module, "get_startup_note", lambda: "acceptance note")
    yield
    mp.undo()


@pytest.fixture(scope="session")
def workspace(tmp_path_factory) -> Path:
    # NOT tmp_path: a ``test_*`` directory name is excluded by the scanner's default patterns
    return tmp_path_factory.mktemp("acc")


@pytest.fixture(scope="session")
def memo() -> Dict[str, Any]:
    return {}


@pytest.fixture(scope="session")
def once(memo) -> Callable[[str, Callable[[], Any]], Any]:
    """``once(key, factory)``: run ``factory`` the first time ``key`` is requested, return the cached value."""
    def get(key: str, factory: Callable[[], Any]) -> Any:
        if key not in memo:
            memo[key] = factory()
        return memo[key]
    return get
