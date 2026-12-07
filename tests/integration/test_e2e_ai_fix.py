"""End to end: the AI fix lane on a finding no codemod can fix.  ``fix_template_raw`` renders the whole request
value as a template, so ``FixEngine`` refuses (no constant template exists); a scripted advisor (no model is
called) answers like a model would and every candidate goes through the real six-step proof (real Flask adapter,
real ``LocalSandbox``, the SSTI verifier's own oracle and controls).

* a candidate that keeps rendering request data is rejected by the proof (the exploit still reproduces) and its
  rejection is shown to the next request;
* a candidate that returns the value as escaped text is proven.
"""
from __future__ import annotations

import pytest

pytest.importorskip("flask")

from pyspector.fix.ai_fix import FILE_CLOSE, FILE_OPEN, LANE_LLM, FixAIReply, build_prompt, search  # noqa: E402
from pyspector.fix.engine import FixEngine  # noqa: E402
from pyspector.fix.models import PROOF_SANDWICH_STEPS  # noqa: E402
from pyspector.fix.operators.base import NoSafeFix  # noqa: E402
from test_e2e_fix_template import (  # noqa: E402,F401  (shared harness; the autouse fixture must exist here)
    _disposable,
    copy_fixture,
    descriptor_for,
    prove,
    verify,
)

STILL_RENDERS = '''"""Fixture (vulnerable): the whole template string comes from the request (no constant template to keep)."""
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/render")
def render():
    tpl = request.args.get("tpl", "hello").strip()
    return render_template_string(tpl)
'''

AS_TEXT = '''"""Fixture (vulnerable): the whole template string comes from the request (no constant template to keep)."""
from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/render")
def render():
    tpl = request.args.get("tpl", "hello")
    return escape(tpl)
'''


class Scripted:
    def __init__(self, files):
        self.files = list(files)
        self.requests = []
        self.prompts = []

    def describe(self):
        return {"model": "scripted"}

    def propose(self, request, timeout_s):
        self.requests.append(request)
        self.prompts.append(build_prompt(request))
        text = self.files.pop(0)
        return FixAIReply(text="%s\n%s%s\n" % (FILE_OPEN, text, FILE_CLOSE), model="scripted")


def test_the_ai_lane_fixes_what_no_codemod_can_and_the_proof_judges_every_candidate(tmp_path_factory, tmp_path):
    root = copy_fixture(tmp_path_factory, "fix_template_raw")
    descriptor = descriptor_for(root, "ssti")
    engine, verification = verify(root, descriptor)
    refusal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(refusal, NoSafeFix)

    advisor = Scripted([STILL_RENDERS, AS_TEXT])
    work = tmp_path / "work"
    out = search(root, descriptor, verification, advisor,
                 lambda proposal: prove(root, descriptor, engine, verification, proposal, work),
                 [])
    fix = out.result
    assert fix is not None and fix.outcome == "proven", "%s: %s" % (fix and fix.outcome, fix and fix.reason)
    assert [s.name for s in fix.steps] == list(PROOF_SANDWICH_STEPS) and not fix.proof_errors()
    assert fix.operator == LANE_LLM and "escape(tpl)" in fix.diff and fix.benign_status == 200
    assert out.info["winning_lane"] == LANE_LLM and out.info["attempts"] == 2
    # the first candidate was judged by the proof, not by the lane, and its failure reached the second request
    assert "still produces the effect" in out.rejected[0].reason
    assert "still produces the effect" in advisor.prompts[1] and ".strip()" in advisor.prompts[1]
    assert "render_template_string(tpl)" in (root / "app.py").read_text()     # the scanned tree is untouched
