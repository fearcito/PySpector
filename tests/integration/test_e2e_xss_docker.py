"""End to end in Docker: a reflected XSS (``Markup`` of request data) verified by REAL script execution in Chromium
running in a container on the sandbox network (``verify.oracle.docker_browser``), and the escaping fix proven.
Before the Docker browser, every XSS finding was ``inconclusive`` under the Docker runtime (the host browser cannot
reach ``http://app``).

Needs Docker and the browser image (built from ``mcr.microsoft.com/playwright/python``, ~3 GB): skips unless a browser
image (or its base) is present locally or ``PYSPECTOR_E2E_PULL=1``.  No ``pyspector-*`` container is left behind.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from pyspector.verify.oracle.docker_browser import BROWSER_BASE_IMAGE
from pyspector.verify.sandbox.network import DockerCLI, docker_available
from test_e2e_flask_command import find, run_cli

CLI = DockerCLI()
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask" / "xss_markup_text"


def _ready() -> bool:
    try:
        if not docker_available(CLI):
            return False
        if os.environ.get("PYSPECTOR_E2E_PULL") == "1":
            return True
        browser = CLI.run(["images", "-q", "pyspector-browser"], timeout=30, check=False).out.strip()
        base = CLI.run(["image", "inspect", BROWSER_BASE_IMAGE], timeout=30, check=False).returncode == 0
        return bool(browser or base) and CLI.run(["image", "inspect", "python:3.12-slim"], timeout=30,
                                                 check=False).returncode == 0
    except Exception:  # pragma: no cover
        return False


pytestmark = pytest.mark.skipif(not _ready(), reason="Docker or the Playwright browser image is not available")


def _containers() -> set:
    out = CLI.run(["ps", "-a", "--filter", "name=pyspector-", "--format", "{{.Names}}"], timeout=60, check=False).out
    return set(out.split())


def test_reflected_xss_is_executed_in_the_sandbox_browser_and_the_fix_proven(tmp_path: Path):
    root = tmp_path / "site"
    shutil.copytree(FIXTURE, root)
    before = _containers()
    result, report = run_cli([str(root), "--verify", "strict", "--fix", "--runtime", "docker"],
                             tmp_path / "report.json")
    assert result.exit_code == 0, result.output
    issue = find(report, "PY105")
    exploitation = issue["exploitation"]
    assert exploitation["outcome"] == "verified", exploitation
    assert exploitation["evidence"]["oracle"]["kind"] == "browser-xss" and exploitation["evidence"]["oracle"]["observed"]
    assert issue["fix"]["outcome"] == "proven", issue["fix"].get("reason")
    assert _containers() <= before
