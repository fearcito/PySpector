"""End-to-end: XSS verifier through ``VerificationEngine`` + the real Flask adapter + a real ``LocalSandbox``.

Playwright is not required: the browser oracle is a deterministic stand-in (``StandInBrowser``) that fetches the
page from the live app and decides - with its own, independent rules - whether the planned token's script would
run (HTML content type, event handler / inline script that really executes, CSP).  The verifier's own HTML parsing
(prefilter) is therefore cross-checked by a second implementation.  Real scanner findings on copies of the Flask
fixtures (outside ``tests/fixtures``); loopback only; ``PYSPECTOR_DISPOSABLE=1``.

* vulnerable shapes (text node, quoted attribute, script string, template file, POST form, stored comment) are
  ``verified``: browser execution evidence, the planned sink observed with this run's canary, negative control clean;
* safe variants (hand-rolled escaping, stripped brackets, text/plain, CSP) and the false-verification trap (a
  disabled sink whose error page echoes the payload) are NOT verified;
* without a usable browser the outcome is ``inconclusive`` (never ``verified``, never ``not-reproduced``).
"""
from __future__ import annotations

import ast
import json
import re
import shutil
import urllib.error
import urllib.request
import warnings
from pathlib import Path
from typing import List, Optional, Sequence
from urllib.parse import urlencode

import pytest

pytest.importorskip("flask")

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules
from pyspector.findings.enrich import descriptors_from_issues
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.families.xss import VERIFIER, use_browser
from pyspector.verify.models import RequestSpec
from pyspector.verify.options import VerifyOptions
from pyspector.verify.oracle.browser import BrowserOracle, BrowserResult, FakeBrowser, url_for_spec
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


@pytest.fixture(autouse=True)
def disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


# --------------------------------------------------------------------------------------------
# stand-in browser (independent of the verifier's parser)
# --------------------------------------------------------------------------------------------

class StandInBrowser(BrowserOracle):
    """Fetches the page like a browser would and reports which expected tokens "execute".

    Execution rules (deliberately simple and independent of ``xss.py``): the body must be served as HTML and not
    as an attachment; a Content-Security-Policy without ``'unsafe-inline'`` blocks everything; then a token runs if
    the page contains an auto-firing ``<img onerror>`` / ``<svg onload>`` carrying the call, or a ``<script>``
    whose text calls the binding right after a statement boundary (not inside a still-open string)."""

    name = "stand-in"

    def __init__(self) -> None:
        self.visits: List[str] = []

    def available(self) -> bool:
        return True

    def visit(self, spec: RequestSpec, *, base_url: str, tokens: Sequence[str], oracle_url: Optional[str] = None,
              timeout_s: float = 10.0, settle_ms: int = 500) -> BrowserResult:
        url = url_for_spec(base_url, spec)
        self.visits.append(url)
        data = None
        headers = {}
        if spec.method == "POST":
            pairs = [(k, v) for k, vals in (spec.form or {}).items() for v in vals]
            data = urlencode(pairs).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, headers=headers, method=spec.method)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                status, hdrs, body = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:            # error pages are rendered too
            status, hdrs, body = exc.code, exc.headers, exc.read()
        text = body.decode("utf-8", "replace")
        result = BrowserResult(status=status, final_url=url)
        ctype = (hdrs.get("Content-Type") or "text/html").split(";")[0].strip().lower()
        csp = hdrs.get("Content-Security-Policy") or ""
        if ctype not in ("text/html", "application/xhtml+xml") or "attachment" in (hdrs.get("Content-Disposition") or ""):
            return result
        if csp and "'unsafe-inline'" not in csp:
            return result
        for token in tokens:
            call = r'pyspector_xss\(["\']?%s' % re.escape(token)
            ran = bool(re.search(r"<img[^>]*\sonerror=%s" % call, text)) or \
                bool(re.search(r"<svg[^>]*\sonload=%s" % call, text))
            for script in re.findall(r"<script>(.*?)</script>", text, re.S):
                # a quote that closes the string, then a statement calling the binding
                if re.search(r"(^|[;{}\n]|\"\s*;|'\s*;)\s*" + call, script) and not re.search(r'\\"\s*;\s*pyspector', script):
                    ran = True
            if ran:
                result.executed.append(token)
        result.observed = any(t in result.executed for t in tokens)
        return result


# --------------------------------------------------------------------------------------------
# harness
# --------------------------------------------------------------------------------------------

def copy_fixture(tmp_path: Path, name: str, label: str = "") -> Path:
    dest = tmp_path / ("e2e_" + (label or name)) / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def scan(root: Path) -> List[FindingDescriptor]:
    files = []
    for path in sorted(root.rglob("*.py")):
        code = path.read_text(encoding="utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files.append({"file_path": path.relative_to(root).as_posix(), "content": code, "ast_json": ast_json})
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
    if not any(getattr(i, "semantic_json", None) for i in issues):
        pytest.skip("the Rust core does not populate Issue.semantic_json")
    return descriptors_from_issues(issues, str(root))


def make_engine(root: Path) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=2.0,
                            max_attempts=6, limits=ResourceLimits(build_timeout_s=30, start_timeout_s=30,
                                                                  request_timeout_s=10))
    return VerificationEngine(root, options)


def verify_one(root: Path, browser: Optional[BrowserOracle] = None):
    found = [d for d in scan(root) if d.verifier == "xss"]
    assert found, "the scanner produced no XSS finding"
    d = found[0]
    with use_browser(browser if browser is not None else StandInBrowser()):
        return d, make_engine(root).verify([d])[d.finding_id]


def assert_causal_proof(result, call: str = "Markup") -> None:
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.oracle.kind == "browser-xss" and result.oracle.observed
    assert result.oracle.data["token"] in result.oracle.data["executed"]
    so = result.sink_observation
    assert so is not None and so.matched_planned_sink and so.carries_canary and so.call == call
    kinds = {c.kind: c for c in result.controls}
    assert kinds["negative"].passed and not kinds["negative"].effect_observed
    assert kinds["legitimate"].passed
    assert result.reproduction is not None and result.reproduction.requests
    assert result.plan.verifier == "xss"


# --------------------------------------------------------------------------------------------
# vulnerable shapes
# --------------------------------------------------------------------------------------------

def test_text_node_is_verified_with_a_context_specific_payload(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "xss_markup_text"))
    assert_causal_proof(r)
    assert r.plan.shape["context"] == "text" and r.plan.shape["flow"] == "reflected"
    assert r.plan.request.query["name"][0].startswith("<img src=x onerror=pyspector_xss(")
    token = r.plan.oracle.params["tokens"][0]
    assert token in r.plan.request.query["name"][0]
    fields = r.to_report_fields()
    assert fields["exploitation"]["outcome"] == "verified" and fields["poc"]["commands"]
    assert fields["exploitation"]["evidence"]["oracle"]["kind"] == "browser-xss"


def test_double_quoted_attribute_is_verified_with_a_breakout(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "xss_template_attr"))
    assert_causal_proof(r)
    assert r.plan.shape["context"] == "attr-dq"
    assert r.plan.request.query["q"][0].startswith('">')


def test_javascript_string_is_verified_with_a_string_breakout(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "xss_script_string"))
    assert_causal_proof(r)
    assert r.plan.shape["context"] == "script-dq" and r.plan.shape["payload"] == "js-dq"
    assert r.plan.request.query["user"][0].startswith('";pyspector_xss(')


def test_template_file_context_is_read_statically(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "xss_template_file"))
    assert_causal_proof(r)
    assert r.plan.shape["context"] == "text"
    assert r.plan.request.encoding == "query"


def test_post_form_reflection_is_verified(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "xss_post_form"))
    assert_causal_proof(r)
    assert r.plan.request.method == "POST" and r.plan.request.encoding == "form"
    assert r.plan.request.form["msg"][0].startswith("<img")


def test_stored_comment_is_verified_through_the_render_page(tmp_path):
    browser = StandInBrowser()
    d, r = verify_one(copy_fixture(tmp_path, "xss_stored"), browser)
    assert_causal_proof(r)
    assert r.plan.shape["flow"] == "stored" and r.plan.request.method == "POST"
    assert r.plan.oracle.params["visit"] and r.plan.oracle.params["visit"][0]["path"] == "/comments"
    assert r.oracle.data["page"] == "/comments"
    assert any(v.endswith("/comments") for v in browser.visits)       # the render page, not the store request


def test_context_probe_retargets_when_the_slot_cannot_be_read_statically(tmp_path):
    """The template is picked from a table at run time (static analysis: unknown context).  The benign probe shows a
    single-quoted attribute, so the request is re-targeted from the universal polyglot to the specific breakout."""
    d, r = verify_one(copy_fixture(tmp_path, "xss_dynamic_template"))
    assert_causal_proof(r)
    probe = r.oracle.data.get("context_probe")
    assert probe and probe["retargeted"] and probe["contexts"][0]["category"] == "attr-sq"
    assert r.plan.shape["context"] == "attr-sq" and r.plan.shape["payload"] == "attr-sq-img"
    assert r.plan.request.query["q"][0].startswith("'>")            # frozen into the stored plan / reproduction


# --------------------------------------------------------------------------------------------
# safe variants and false-verification negatives
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, expected_reason", [
    ("xss_safe_escaped", "html-escaped"),
    ("xss_safe_stripped", "inert"),
    ("xss_safe_plaintext", "non-html"),
])
def test_neutralised_output_is_not_verified(tmp_path, name, expected_reason):
    browser = StandInBrowser()
    d, r = verify_one(copy_fixture(tmp_path, name), browser)
    assert r.outcome == "not-reproduced" and not r.is_verified()
    # the sink WAS reached with the canary (status 200) but the payload never became executable: no browser visit
    assert r.attempts and all(a.status == 200 and a.sink_observed and not a.effect_observed for a in r.attempts)
    assert browser.visits == []


def test_csp_blocked_payload_is_not_verified(tmp_path):
    browser = StandInBrowser()
    d, r = verify_one(copy_fixture(tmp_path, "xss_safe_csp"), browser)
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert browser.visits                                    # landed unescaped, so the browser was consulted
    assert all(a.sink_observed and not a.effect_observed for a in r.attempts)


def test_script_through_an_error_page_without_the_planned_sink_is_not_verified(tmp_path):
    """The error page echoes the payload unescaped, so a script DOES run - but the planned sink is never reached."""
    d, r = verify_one(copy_fixture(tmp_path, "xss_unreached"))
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert r.attempts and all(a.status == 400 and not a.sink_observed for a in r.attempts)
    assert any(a.effect_observed for a in r.attempts)         # the oracle saw the script; the sink binding refused it


def test_browser_that_claims_execution_on_an_escaped_page_cannot_verify(tmp_path):
    liar = _Liar()
    d, r = verify_one(copy_fixture(tmp_path, "xss_safe_escaped"), liar)
    assert r.outcome == "not-reproduced" and not r.is_verified()
    assert liar.visits == 0          # the prefilter rejected every page before the browser could be asked


class _Liar(BrowserOracle):
    name = "liar"

    def __init__(self) -> None:
        self.visits = 0

    def available(self) -> bool:
        return True

    def visit(self, spec, *, base_url, tokens, oracle_url=None, timeout_s=10.0, settle_ms=500):
        self.visits += 1
        return BrowserResult(executed=list(tokens), observed=True, status=200)


# --------------------------------------------------------------------------------------------
# no browser: inconclusive, never verified
# --------------------------------------------------------------------------------------------

def test_without_a_browser_the_vulnerable_app_is_inconclusive(tmp_path):
    root = copy_fixture(tmp_path, "xss_markup_text")
    d, r = verify_one(root, FakeBrowser(is_available=False, reason="playwright is not installed"))
    assert r.outcome == "inconclusive" and not r.is_verified()
    assert r.reason == "browser-unavailable"          # the verifier's explicit inconclusive_reason (engine honours it)
    assert r.oracle.observed is False and r.oracle.data["reason"] == "browser-unavailable"
    assert "browser-unavailable" in r.oracle.detail
    assert r.sink_observation is not None and r.sink_observation.matched_planned_sink
    fields = r.to_report_fields()
    assert fields["exploitation"]["outcome"] == "inconclusive" and "poc" not in fields


def test_without_a_browser_a_neutralised_page_is_still_not_reproduced(tmp_path):
    d, r = verify_one(copy_fixture(tmp_path, "xss_safe_escaped"), FakeBrowser(is_available=False))
    assert r.outcome == "not-reproduced"


def test_default_browser_here_is_never_a_source_of_verification(tmp_path):
    """Whatever the host has installed, the default oracle can only add evidence: with Playwright absent the result is
    inconclusive, with it present the real verdict applies - verified requires the real browser."""
    root = copy_fixture(tmp_path, "xss_markup_text")
    found = [d for d in scan(root) if d.verifier == "xss"]
    with use_browser(None):
        r = make_engine(root).verify(found[:1])[found[0].finding_id]
    assert r.outcome in ("inconclusive", "verified", "not-reproduced")
    if r.outcome == "verified":
        assert r.oracle.observed and r.oracle.data["executed"]
    else:
        assert not r.is_verified()


# --------------------------------------------------------------------------------------------
# replay (fix-proof seam)
# --------------------------------------------------------------------------------------------

def test_replay_reproduces_on_a_copy_and_not_after_the_fix(tmp_path):
    root = copy_fixture(tmp_path, "xss_markup_text", "orig")
    d, r = verify_one(root)
    assert_causal_proof(r)
    eng = make_engine(root)
    with use_browser(StandInBrowser()):
        same = eng.replay(copy_fixture(tmp_path, "xss_markup_text", "copy"), r.plan, d)
        assert same.outcome == "verified" and same.effect_observed
        assert set(r.plan.oracle.params["tokens"]).isdisjoint(same.result.plan.oracle.params["tokens"])
        fixed = copy_fixture(tmp_path, "xss_markup_text", "fixed")
        app = fixed / "app.py"
        app.write_text(app.read_text().replace('Markup("<h1>Hello " + name + "</h1>")',
                                               'Markup("<h1>Hello %s</h1>") % name'))
        after = eng.replay(fixed, r.plan, d)
    assert after.outcome == "not-reproduced" and not after.effect_observed and not after.oracle_effect
