"""Real-browser XSS oracle: Playwright + Chromium against the fixture apps through ``VerificationEngine``.

Runs ONLY when Playwright and its Chromium build are installed (otherwise skipped).  Setup:

    pip install playwright
    python -m playwright install chromium            # on Linux add --with-deps

Run: ``PYSPECTOR_DISPOSABLE=1 pytest tests/integration/test_xss_playwright.py -q``

What it proves (the same invariants as ``test_e2e_families_xss.py``, with the real script execution evidence):
vulnerable fixtures are ``verified`` because the payload's call to the exposed ``pyspector_xss`` binding with THIS
run's token really ran in Chromium (and the negative control did not); neutralised variants (escaped, stripped,
text/plain, CSP) are not verified.  The browser only reaches the app and oracle origins (loopback).
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import List

import pytest

from pyspector.verify.oracle.browser import PlaywrightBrowser

_BROWSER = PlaywrightBrowser()
pytestmark = pytest.mark.skipif(not _BROWSER.available(),
                                reason="playwright/chromium not installed: %s" % _BROWSER.unavailable_reason())

pytest.importorskip("flask")

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.families.xss import use_browser
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.limits import ResourceLimits

from test_e2e_families_xss import FIXTURES, scan  # noqa: E402  (shared harness; pytest puts this dir on sys.path)


@pytest.fixture(autouse=True)
def disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def verify(tmp_path: Path, name: str):
    root = tmp_path / name
    shutil.copytree(FIXTURES / name, root, ignore=shutil.ignore_patterns("__pycache__"))
    found: List[FindingDescriptor] = [d for d in scan(root) if d.verifier == "xss"]
    assert found
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=3.0,
                            max_attempts=6, limits=ResourceLimits(build_timeout_s=30, start_timeout_s=30,
                                                                  request_timeout_s=15))
    with use_browser(_BROWSER):
        return VerificationEngine(root, options).verify(found[:1])[found[0].finding_id]


@pytest.mark.parametrize("name", ["xss_markup_text", "xss_template_attr", "xss_script_string", "xss_post_form",
                                  "xss_template_file", "xss_stored", "xss_dynamic_template"])
def test_vulnerable_fixture_executes_in_chromium(tmp_path, name):
    r = verify(tmp_path, name)
    assert r.outcome == "verified", r.reason
    assert r.is_verified() and r.oracle.kind == "browser-xss"
    assert r.oracle.data["token"] in r.oracle.data["executed"]
    assert {c.kind: c.passed for c in r.controls} == {"negative": True, "legitimate": True}


@pytest.mark.parametrize("name", ["xss_safe_escaped", "xss_safe_stripped", "xss_safe_plaintext", "xss_safe_csp",
                                  "xss_unreached"])
def test_neutralised_fixture_is_not_verified(tmp_path, name):
    r = verify(tmp_path, name)
    assert r.outcome == "not-reproduced" and not r.is_verified()
