"""The XSS browser oracle inside the Docker sandbox: the image (official Playwright browsers + the matching Python
package + PySpector's own browser module), the locked-down container on the run's network, the JSON visit
protocol, and the XSS verifier choosing it when the app is only reachable on the sandbox network."""
from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, List

from pyspector.verify.models import RequestSpec
from pyspector.verify.oracle import docker_browser as DB
from pyspector.verify.oracle.browser import BrowserResult


class FakeCLI:
    def __init__(self, visit_out: str = "", image_exists: bool = False, run_rc: int = 0) -> None:
        self.calls: List[List[str]] = []
        self.inputs: List[Any] = []
        self.visit_out = visit_out
        self.image_exists = image_exists
        self.run_rc = run_rc

    def run(self, args, *, timeout=60.0, input=None, check=True):
        self.calls.append(list(args))
        self.inputs.append(input)
        rc, out = 0, ""
        if args[:2] == ["image", "inspect"]:
            rc = 0 if self.image_exists else 1
        elif args[0] == "run":
            rc = self.run_rc
        elif args[0] == "exec":
            out = self.visit_out
        return SimpleNamespace(returncode=rc, out=out, err="boom" if rc else "")


def test_the_image_adds_the_matching_playwright_package_and_runs_unprivileged():
    text = DB.browser_dockerfile()
    assert text.startswith("FROM mcr.microsoft.com/playwright/python:v%s-" % DB.PLAYWRIGHT_VERSION)
    assert "pip install --no-cache-dir --break-system-packages playwright==%s" % DB.PLAYWRIGHT_VERSION in text
    assert "USER pwuser" in text
    args = DB.browser_run_args("pyspector-browser-aaaa1111", "net", "img", ["--label", "x=y"])
    assert args[args.index("--network") + 1] == "net" and args[args.index("--cap-drop") + 1] == "ALL"
    assert "no-new-privileges" in args and args[args.index("--user") + 1] == "pwuser"
    assert args[-2:] == ["sleep", "infinity"]


def test_a_visit_is_one_json_round_trip_into_the_container():
    result = {"available": True, "executed": ["pysabc"], "observed": True, "status": 200, "final_url": "http://app:8000/x",
              "blocked": [], "dialogs": [], "console": [], "error": None, "duration_s": 0.4, "extra": 1}
    cli = FakeCLI(visit_out=json.dumps(result))
    browser = DB.DockerBrowser(cli, name="pyspector-browser-aaaa1111", network="net", labels=[])
    out = browser.visit(RequestSpec(method="GET", path="/greet", query={"n": ["<img>"]}), base_url="http://app:8000",
                        tokens=["pysabc"], oracle_url="http://oracle:9000")
    assert isinstance(out, BrowserResult) and out.observed and out.executed == ["pysabc"]
    exec_call = [c for c in cli.calls if c[0] == "exec"][0]
    assert exec_call[:3] == ["exec", "-i", "pyspector-browser-aaaa1111"]
    job = json.loads(cli.inputs[cli.calls.index(exec_call)].decode())
    assert job["spec"]["path"] == "/greet" and job["base_url"] == "http://app:8000" and job["tokens"] == ["pysabc"]
    assert any(c[0] == "build" for c in cli.calls) and any(c[0] == "run" for c in cli.calls)
    browser.close()
    assert cli.calls[-1] == ["rm", "-f", "pyspector-browser-aaaa1111"]


def test_a_browser_that_cannot_start_is_unavailable_never_a_verdict():
    browser = DB.DockerBrowser(FakeCLI(image_exists=True, run_rc=1), name="pyspector-browser-aaaa1111",
                               network="net", labels=[])
    assert not browser.available() and "cannot start" in browser.unavailable_reason()
    out = browser.visit(RequestSpec(), base_url="http://app:8000", tokens=["t"])
    assert out.available is False and not out.observed


def test_the_xss_verifier_uses_the_sandbox_browser_for_a_sandbox_only_app():
    from pyspector.verify.families.xss import VERIFIER

    chosen = DB.DockerBrowser(FakeCLI(image_exists=True), name="pyspector-browser-aaaa1111", network="net", labels=[])
    run = SimpleNamespace(base_url="http://app:8000", sandbox_browser=lambda: chosen)
    browser, reason, _detail = VERIFIER._browser_ready(SimpleNamespace(run=run))
    assert browser is chosen and reason == ""
