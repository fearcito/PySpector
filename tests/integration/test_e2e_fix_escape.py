"""End-to-end proof for ``context-aware-escaping``: Flask fixture -> REAL scanner descriptor ->
``VerificationEngine`` (real Flask adapter + real ``LocalSandbox``, the real ``xss`` verifier driven by a
deterministic stand-in for the browser oracle, so Playwright is not required) -> ``FixEngine`` proposes the
operator -> ``prove_fix`` (six-step sandwich, the project's own pytest suite included) with the engine's replay as
the ``ExploitRunner``.

* ``fix_escape_markup`` ``Markup("Hello <b>" + name + "</b>")``        -> ``Markup(...).format(name)`` -> ``proven``
* ``fix_escape_rich``   a bio that is meant to carry HTML (project tests) -> ``escape(...)``             -> ``regressed``
* ``fix_escape_helper`` a developer helper wraps the value                -> not provably request data   -> ``no-safe-fix``

Loopback only; no external network.  Helpers are shared with ``test_e2e_fix_template.py``.
"""
from __future__ import annotations

import re
import urllib.error
import urllib.request
from typing import List, Optional, Sequence
from urllib.parse import urlencode

import pytest

pytest.importorskip("flask")

from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators.base import NoSafeFix
from pyspector.verify.families.xss import use_browser
from pyspector.verify.models import RequestSpec
from pyspector.verify.oracle.browser import BrowserOracle, BrowserResult, url_for_spec
from test_e2e_fix_template import (  # noqa: F401  (shared harness; the autouse fixture must exist in this module)
    ReplayRunner,
    _disposable,
    assert_proven,
    copy_fixture,
    descriptor_for,
    fixed_copy,
    prove,
    verify,
    write_project_tests,
)

OPERATOR = "context-aware-escaping"


class StandInBrowser(BrowserOracle):
    """Fetches the page like a browser would and reports which expected tokens "execute": the body must be served
    as HTML; a token runs when the page carries an auto-firing ``<img onerror>`` / ``<svg onload>`` calling the
    binding or an inline ``<script>`` that calls it at a statement boundary."""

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
            data = urlencode([(k, v) for k, vals in (spec.form or {}).items() for v in vals]).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        request = urllib.request.Request(url, data=data, headers=headers, method=spec.method)
        try:
            with urllib.request.urlopen(request, timeout=timeout_s) as resp:
                status, hdrs, body = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            status, hdrs, body = exc.code, exc.headers, exc.read()
        text = body.decode("utf-8", "replace")
        result = BrowserResult(status=status, final_url=url)
        if (hdrs.get("Content-Type") or "text/html").split(";")[0].strip().lower() not in ("text/html",):
            return result
        for token in tokens:
            call = r'pyspector_xss\(["\']?%s' % re.escape(token)
            ran = bool(re.search(r"<img[^>]*\sonerror=%s" % call, text)) or \
                bool(re.search(r"<svg[^>]*\sonload=%s" % call, text))
            for script in re.findall(r"<script>(.*?)</script>", text, re.S):
                if re.search(r"(^|[;{}\n]|\"\s*;|'\s*;)\s*" + call, script):
                    ran = True
            if ran:
                result.executed.append(token)
        result.observed = any(t in result.executed for t in tokens)
        return result


@pytest.fixture(autouse=True)
def _stand_in_browser():
    with use_browser(StandInBrowser()):
        yield


MARKUP_TESTS = '''def test_default_greeting():
    body = app.test_client().get("/hello").get_data(as_text=True)
    assert body == "<p>Hello <b>world</b></p>"


def test_named_greeting_and_unicode():
    body = app.test_client().get("/hello?name=Ann+%C3%A9").get_data(as_text=True)
    assert body == "<p>Hello <b>Ann é</b></p>"
'''

RICH_TESTS = '''def test_bio_keeps_basic_html():
    body = app.test_client().get("/bio?bio=%3Cb%3Ehi%3C/b%3E").get_data(as_text=True)
    assert body == "<section><b>hi</b></section>"
'''


# --------------------------------------------------------------------------------------------
# Markup of a built string: proven
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def markup(tmp_path_factory):
    # the module-scoped fixture needs the browser stand-in too (function-scoped autouse fixtures run later)
    with use_browser(StandInBrowser()):
        root = copy_fixture(tmp_path_factory, "fix_escape_markup")
        write_project_tests(root, MARKUP_TESTS)
        descriptor = descriptor_for(root, "xss")
        engine, verification = verify(root, descriptor, "browser-xss")
        proposal = FixEngine().propose(root, descriptor, verification)
    return root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_markup")


def test_markup_is_verified_by_the_real_xss_verifier(markup):
    _root, descriptor, _engine, verification, _proposal, _work = markup
    assert descriptor.rule_id == "PY105" and verification.plan.verifier == "xss"
    assert verification.sink_observation.call == "Markup"


def test_markup_fix_proposes_markup_format(markup):
    _root, _d, _engine, _verification, proposal, _work = markup
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    assert '+    greeting = Markup("Hello <b>{}</b>").format(name)' in proposal.diff
    assert "import pyspector" not in proposal.diff and "from pyspector" not in proposal.diff


def test_markup_fix_is_proven_by_the_full_sandwich(markup):
    root, descriptor, engine, verification, proposal, work = markup
    before = (root / "app.py").read_bytes()
    with use_browser(StandInBrowser()):
        result = prove(root, descriptor, engine, verification, proposal, work)
    assert_proven(result, OPERATOR)
    assert (root / "app.py").read_bytes() == before
    assert list(work.iterdir()) == []


def test_markup_fixed_tree_blocks_the_exploit_and_keeps_the_legitimate_request(markup, tmp_path):
    root, descriptor, engine, verification, proposal, _work = markup
    fixed = fixed_copy(root, proposal, tmp_path / "fixed")
    with use_browser(StandInBrowser()):
        after = ReplayRunner(engine).run(fixed, verification.plan, descriptor)
    assert after.error is None and after.effect_observed is False
    assert all(c.passed for c in after.controls)
    assert next(c for c in after.controls if c.kind == "legitimate").status == 200


# --------------------------------------------------------------------------------------------
# a legitimate behaviour the operator cannot see: the proof catches it
# --------------------------------------------------------------------------------------------

def test_rich_text_bio_in_the_projects_tests_makes_the_escape_regressed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_escape_rich")
    write_project_tests(root, RICH_TESTS)
    descriptor = descriptor_for(root, "xss")
    engine, verification = verify(root, descriptor, "browser-xss")
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal) and proposal.operator == OPERATOR
    assert "escape(request.args.get(\"bio\", \"nothing yet\"))" in proposal.diff
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_rich"))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert result.steps[-1].name == "build-and-tests" and not result.steps[-1].passed
    assert result.proof_errors() and result.to_report_fields()["fix"]["outcome"] == "regressed"


# --------------------------------------------------------------------------------------------
# a developer helper in the way: refused
# --------------------------------------------------------------------------------------------

def test_helper_wrapped_value_is_verified_and_reported_as_no_safe_fix(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_escape_helper")
    descriptor = descriptor_for(root, "xss")
    _engine, verification = verify(root, descriptor, "browser-xss")
    result = FixEngine().propose(root, descriptor, verification)
    assert isinstance(result, NoSafeFix)
    assert "not provably request data" in result.reason
    fix = FixEngine.no_safe_fix_result(descriptor, result)
    assert fix.outcome == "no-safe-fix" and fix.proof_errors()
