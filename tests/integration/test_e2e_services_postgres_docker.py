"""End to end in Docker: a Flask app whose SQL injection runs against PostgreSQL, the database its own Compose file
defines.  The sandbox starts that service (official image, the project's credentials, the ``db`` alias the app's
``DATABASE_URL`` uses), the finding is verified by the SQL verifier and the parameterized-query fix is proven,
including the replays of the proof sandwich.  Before ``verify.services`` this app was ``needs-external-database``.

Needs Docker, the ``postgres:16-alpine`` and ``python:3.12-slim`` images, and a package index for ``psycopg2-binary``:
skips cleanly otherwise (set ``PYSPECTOR_E2E_PULL=1`` to let it pull the images).  Only ``pyspector-*`` containers
are created and none is left behind.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from pyspector.verify.sandbox.network import DockerCLI, docker_available
from test_e2e_flask_command import find, run_cli

CLI = DockerCLI()
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask" / "sql_postgres_compose"
IMAGES = ("postgres:16-alpine", "python:3.12-slim")


def _ready() -> bool:
    try:
        if not docker_available(CLI):
            return False
        if os.environ.get("PYSPECTOR_E2E_PULL") == "1":
            return True
        return all(CLI.run(["image", "inspect", i], timeout=30, check=False).returncode == 0 for i in IMAGES)
    except Exception:  # pragma: no cover - any CLI trouble means "not ready"
        return False


pytestmark = pytest.mark.skipif(not _ready(), reason="Docker or the %s images are not available" % ", ".join(IMAGES))


def _containers() -> set:
    out = CLI.run(["ps", "-a", "--filter", "name=pyspector-", "--format", "{{.Names}}"], timeout=60, check=False).out
    return set(out.split())


def test_the_compose_database_is_started_and_the_injection_verified_and_fixed(tmp_path: Path):
    root = tmp_path / "shop"
    shutil.copytree(FIXTURE, root)
    before = _containers()
    result, report = run_cli([str(root), "--verify", "strict", "--fix", "--runtime", "docker"],
                             tmp_path / "report.json")
    assert result.exit_code == 0, result.output
    issue = find(report, "PY101")
    exploitation = issue["exploitation"]
    assert exploitation["outcome"] == "verified", exploitation
    assert exploitation["runtime"] == "docker" and exploitation["evidence"]["sink"]["carries_canary"] is True
    fix = issue["fix"]
    assert fix["outcome"] == "proven", fix.get("reason")
    assert "%s" in fix["diff"] or "%(name)s" in fix["diff"] or "?" in fix["diff"]
    assert _containers() <= before                          # the service containers went with the app
