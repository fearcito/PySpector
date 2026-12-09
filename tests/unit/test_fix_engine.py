"""FixEngine.propose: operator selection (recipes first), validation of edits, whole diffs, refusals."""
from __future__ import annotations

import ast
import dataclasses
import hashlib
import shutil
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.engine import (
    FixCandidate,
    FixEngine,
    FixProposal,
    StaleTreeError,
    combine_proposals,
    propose_fix,
)
from pyspector.fix.operators.base import Edit, FixOperator, Match, NoSafeFix
from pyspector.fix.registry import Registry
from pyspector.telemetry import EventLog
from test_fix_support import FIXTURES, apply_unified_diff, line_of, make_descriptor, write_project

OPERATOR_ID = "shell-free-argument-execution"


@pytest.fixture()
def project(tmp_path):
    root = tmp_path / "proj"
    shutil.copytree(FIXTURES / "cmdi_project", root)
    return root


def digest(root: Path) -> Dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


def ping_descriptor(project: Path, **kw):
    src = (project / "app.py").read_text()
    return make_descriptor("app.py", line_of(src, "os.system("), "os.system", **kw)


class Recipes:
    def __init__(self, *candidates: FixCandidate, boom: bool = False):
        self.candidates = list(candidates)
        self.boom = boom
        self.calls = 0

    def fix_candidates(self, descriptor):
        self.calls += 1
        if self.boom:
            raise RuntimeError("provider exploded")
        return list(self.candidates)


# -- native proposals ------------------------------------------------------------------------

def test_propose_native_fix_produces_whole_diff_and_leaves_tree_untouched(project):
    before = digest(project)
    proposal = FixEngine().propose(project, ping_descriptor(project))
    assert isinstance(proposal, FixProposal)
    assert digest(project) == before                      # the project is only ever read
    assert proposal.operator == OPERATOR_ID
    assert proposal.params == {"reject_leading_dash": True, "preserve_os_system_status": True}
    assert proposal.file == "app.py" and proposal.files == ["app.py"]
    assert proposal.recipe is None and proposal.rejected_recipes == []
    assert proposal.diff.startswith("--- a/app.py\n+++ b/app.py\n@@")
    assert "-    return os.system(f\"echo pinging {host}\")" in proposal.diff
    assert '+    return _run_without_shell(["echo", "pinging", _reject_leading_dash(host)])' in proposal.diff
    old = (project / "app.py").read_text()
    new = apply_unified_diff(old, proposal.diff)
    assert new == proposal.edits[0].new_source == proposal.new_contents["app.py"].decode()
    ast.parse(new)
    assert any("wait status" in n for n in proposal.notes)


def test_diff_is_stable_and_deterministic(project, tmp_path):
    other = tmp_path / "copy"
    shutil.copytree(project, other)
    a = FixEngine().propose(project, ping_descriptor(project))
    b = FixEngine().propose(other, ping_descriptor(other))
    assert a.diff == b.diff and a.diff.endswith("\n")


def test_apply_to_and_restore_roundtrip_and_stale_detection(project, tmp_path):
    proposal = FixEngine().propose(project, ping_descriptor(project))
    copy = tmp_path / "copy"
    shutil.copytree(project, copy)
    original = (copy / "app.py").read_bytes()
    proposal.apply_to(copy)
    assert (copy / "app.py").read_bytes() == proposal.new_contents["app.py"] != original
    with pytest.raises(StaleTreeError):
        proposal.apply_to(copy)                           # no longer the file it was proposed against
    proposal.restore(copy)
    assert (copy / "app.py").read_bytes() == original
    assert proposal.original_digests() == {"app.py": hashlib.sha256(original).hexdigest()}


def test_fix_result_is_prefilled_but_never_proven(project):
    proposal = FixEngine().propose(project, ping_descriptor(project))
    result = proposal.fix_result()
    assert result.outcome == "unproven" and result.operator == OPERATOR_ID
    assert result.diff == proposal.diff and result.files == ["app.py"]
    assert result.proof_errors()          # no steps yet


def test_second_finding_in_same_file_gets_its_own_fix(project):
    src = (project / "app.py").read_text()
    desc = make_descriptor("app.py", line_of(src, "check_output("), "subprocess.check_output")
    proposal = FixEngine().propose(project, desc)
    assert isinstance(proposal, FixProposal)
    assert '+    out = subprocess.check_output(["echo", "record-for", _reject_leading_dash(name)], text=True)' \
        in proposal.diff


def test_combine_proposals_coalesces_helpers_and_fixes_sibling_sinks(project, tmp_path):
    src = (project / "app.py").read_text()
    first = FixEngine().propose(project, ping_descriptor(project, finding_id="pys1-" + "1" * 16))
    second = FixEngine().propose(
        project,
        make_descriptor("app.py", line_of(src, "check_output("), "subprocess.check_output",
                        finding_id="pys1-" + "2" * 16),
    )
    combined = combine_proposals(project, first.finding_id, [first, second])

    assert combined.operator == "combined-safe-fixes"
    assert combined.params["finding_ids"] == [first.finding_id, second.finding_id]
    assert combined.files == ["app.py"]
    assert combined.new_contents["app.py"].count(b"def _reject_leading_dash") == 1
    copy = tmp_path / "combined"
    shutil.copytree(project, copy)
    combined.apply_to(copy)
    fixed = (copy / "app.py").read_text()
    assert "os.system(" not in fixed and "shell=True" not in fixed
    ast.parse(fixed)


def test_combine_proposals_refuses_conflicting_changes_to_the_same_sink(project):
    first = FixEngine().propose(project, ping_descriptor(project, finding_id="pys1-" + "1" * 16))
    alternate_contents = dict(first.new_contents)
    alternate_contents["app.py"] = alternate_contents["app.py"].replace(b'"pinging"', b'"checking"')
    alternate = dataclasses.replace(
        first,
        finding_id="pys1-" + "2" * 16,
        new_contents=alternate_contents,
    )

    with pytest.raises(NoSafeFix, match="overlap"):
        combine_proposals(project, first.finding_id, [first, alternate])


def test_propose_fix_module_function_and_events(project):
    events = EventLog()
    result = propose_fix(project, ping_descriptor(project), events=events)
    assert isinstance(result, FixProposal)
    names = [e["event"] for e in events.events]
    assert "fix.proposed" in names
    assert propose_fix(project, make_descriptor("app.py", 1, "os.system")).__class__ is NoSafeFix


def test_propose_or_raise(project):
    engine = FixEngine()
    assert isinstance(engine.propose_or_raise(project, ping_descriptor(project)), FixProposal)
    with pytest.raises(NoSafeFix):
        engine.propose_or_raise(project, make_descriptor("app.py", 1, "os.system"))


# -- refusals --------------------------------------------------------------------------------

def test_unfixable_command_returns_no_safe_fix_with_reason(tmp_path):
    root = tmp_path / "u"
    shutil.copytree(FIXTURES / "unfixable_project", root)
    src = (root / "app.py").read_text()
    result = FixEngine().propose(root, make_descriptor("app.py", line_of(src, "os.system("), "os.system"))
    assert isinstance(result, NoSafeFix)
    assert "pipe" in result.reason and result.operator == OPERATOR_ID
    fix = FixEngine.no_safe_fix_result(make_descriptor("app.py", 1), result)
    assert fix.outcome == "no-safe-fix" and "pipe" in fix.reason
    assert fix.to_report_fields()["fix"]["outcome"] == "no-safe-fix"
    assert (root / "app.py").read_text() == src


def test_family_without_operator(project):
    result = FixEngine().propose(project, ping_descriptor(project, family="sql-injection"))
    assert isinstance(result, NoSafeFix) and "no fix operator applies" in result.reason


def test_operator_not_applicable_to_this_sink(project):
    src = (project / "app.py").read_text()
    result = FixEngine().propose(project, make_descriptor("app.py", line_of(src, "import os"), "os.system"))
    assert isinstance(result, NoSafeFix) and "no fix operator applies" in result.reason


@pytest.mark.parametrize("file_path,fragment", [
    ("missing.py", "does not exist"),
    ("../outside.py", "outside the project"),
    ("", "no file path"),
])
def test_bad_file_paths(project, tmp_path, file_path, fragment):
    (tmp_path / "outside.py").write_text("import os\nos.system(f'x {y}')\n")
    result = FixEngine().propose(project, make_descriptor(file_path, 2, "os.system"))
    assert isinstance(result, NoSafeFix) and fragment in result.reason


def test_symlink_escaping_the_project_is_refused(project, tmp_path):
    outside = tmp_path / "secret.py"
    outside.write_text("import os\ndef f(h):\n    os.system(f'x {h}')\n")
    (project / "link.py").symlink_to(outside)
    result = FixEngine().propose(project, make_descriptor("link.py", 3, "os.system"))
    assert isinstance(result, NoSafeFix) and "outside the project" in result.reason
    assert outside.read_text().startswith("import os")


def test_unparseable_file_is_refused(project):
    (project / "broken.py").write_text("def (:\n")
    result = FixEngine().propose(project, make_descriptor("broken.py", 1, "os.system"))
    assert isinstance(result, NoSafeFix) and "cannot read/parse" in result.reason


# -- recipes ---------------------------------------------------------------------------------

def test_stable_recipe_selects_operator_and_params_first(project):
    recipes = Recipes(FixCandidate(OPERATOR_ID, {"reject_leading_dash": False}, "recipe-abc", "stable"))
    proposal = FixEngine().propose(project, ping_descriptor(project), recipes=recipes)
    assert proposal.params == {"reject_leading_dash": False, "preserve_os_system_status": True}
    assert "_reject_leading_dash" not in proposal.diff
    assert proposal.recipe.id == "recipe-abc" and proposal.recipe.kind == "fix"
    assert proposal.recipe.maturity == "stable" and proposal.recipe.role == "accelerated"
    assert proposal.fix_result().recipe.id == "recipe-abc"


def test_candidate_maturity_is_runnable_guidance_and_quarantined_are_inert(project):
    for maturity, used in (("candidate", True), ("stable", True), ("guidance", False), ("quarantined", False)):
        recipes = Recipes(FixCandidate(OPERATOR_ID, {"reject_leading_dash": False}, "r1", maturity))
        proposal = FixEngine().propose(project, ping_descriptor(project), recipes=recipes)
        assert (proposal.recipe is not None) == used, maturity
        assert (proposal.params["reject_leading_dash"] is False) == used, maturity


def test_recipe_with_unknown_operator_or_bad_params_is_rejected_and_native_runs(project):
    recipes = Recipes(
        FixCandidate("exec-arbitrary-code", {}, "bad-op", "stable"),
        FixCandidate(OPERATOR_ID, {"reject_leading_dash": "no"}, "bad-param", "stable"),
        FixCandidate(OPERATOR_ID, {"python": "os.system('id')"}, "bad-code", "stable"),
    )
    events = EventLog()
    proposal = FixEngine(events=events).propose(project, ping_descriptor(project), recipes=recipes)
    assert proposal.recipe is None and proposal.params == {"reject_leading_dash": True, "preserve_os_system_status": True}
    assert [r.id for r in proposal.rejected_recipes] == ["bad-op", "bad-param", "bad-code"]
    assert all(r.role == "rejected" for r in proposal.rejected_recipes)
    assert sum(1 for e in events.events if e["event"] == "fix.recipe_rejected") == 3


def test_recipe_for_other_family_operator_is_rejected(project):
    class Other(FixOperator):
        id = "other-family-op"
        families = ("ssti",)

        def describe(self):
            return "x"

        def match(self, ctx):
            raise AssertionError("must never run for a command-injection finding")

        def apply(self, match, params):
            raise AssertionError

    base = registry.default_registry()
    reg = Registry([registry.get(i) for i in base.ids()] + [Other()])
    recipes = Recipes(FixCandidate("other-family-op", {}, "wrong-family", "stable"))
    proposal = FixEngine(registry=reg).propose(project, ping_descriptor(project), recipes=recipes)
    assert proposal.operator == OPERATOR_ID and proposal.rejected_recipes[0].id == "wrong-family"


def test_broken_recipe_provider_never_breaks_fixing(project):
    recipes = Recipes(boom=True)
    proposal = FixEngine().propose(project, ping_descriptor(project), recipes=recipes)
    assert isinstance(proposal, FixProposal) and recipes.calls == 1


def test_recipe_attempt_that_refuses_is_recorded_as_rejected(project):
    # the recipe picks the right operator but the finding is unfixable: refusal reasons are kept
    root = project.parent / "u2"
    shutil.copytree(FIXTURES / "unfixable_project", root)
    src = (root / "app.py").read_text()
    recipes = Recipes(FixCandidate(OPERATOR_ID, {"reject_leading_dash": False}, "r9", "stable"))
    result = FixEngine().propose(root, make_descriptor("app.py", line_of(src, "os.system("), "os.system"),
                                 recipes=recipes)
    assert isinstance(result, NoSafeFix) and "pipe" in result.reason
    assert result.reason.count("pipe") == 1               # identical refusals are not repeated


def test_recipe_role_enabled_when_native_defaults_could_not_fix_it(project):
    class Gated(FixOperator):
        id = "gated-op"
        families = ("command-injection",)
        param_schema = {"type": "object", "additionalProperties": False,
                        "properties": {"force": {"type": "boolean", "default": False}}}

        def describe(self):
            return "only fixes when told to"

        def match(self, ctx):
            return Match(self.id, ctx.file, ctx.locate_sink_call())

        def apply(self, match, params):
            raise AssertionError("overridden below")

    class GatedFix(Gated):
        def apply(self, match, params):
            if not params["force"]:
                raise NoSafeFix("not forced")
            text = (project / "app.py").read_text().replace('os.system(f"echo pinging {host}")', 'os.system("echo x")')
            return Edit(file=match.file, new_source=text)

    reg = Registry([GatedFix()])
    forced = Recipes(FixCandidate("gated-op", {"force": True}, "rg", "stable"))
    proposal = FixEngine(registry=reg).propose(project, ping_descriptor(project), recipes=forced)
    assert isinstance(proposal, FixProposal) and proposal.recipe.role == "enabled"
    # without the recipe the native default refuses
    refused = FixEngine(registry=reg).propose(project, ping_descriptor(project))
    assert isinstance(refused, NoSafeFix) and refused.reason == "not forced"
    # the real operator succeeds natively, so a recipe selecting it only accelerates
    accelerated = FixEngine().propose(project, ping_descriptor(project),
                                      recipes=Recipes(FixCandidate(OPERATOR_ID, {}, "ra", "candidate")))
    assert accelerated.recipe.role == "accelerated" and accelerated.recipe.maturity == "candidate"


# -- edit validation (fake operators) ---------------------------------------------------------

class Scripted(FixOperator):
    families = ("command-injection",)

    def __init__(self, op_id: str, builder, post: Optional[List[str]] = None):
        self.id = op_id
        self._builder = builder
        self._post = post or []

    def describe(self):
        return "scripted"

    def match(self, ctx):
        return Match(self.id, ctx.file, ctx.locate_sink_call())

    def apply(self, match, params):
        return self._builder(match)

    def postconditions(self, ctx, edit, params):
        return list(self._post)


def run_scripted(project, builder, post=None):
    reg = Registry([Scripted("scripted-op", builder, post)])
    return FixEngine(registry=reg).propose(project, ping_descriptor(project))


def test_edit_that_does_not_parse_is_refused(project):
    result = run_scripted(project, lambda m: Edit(file=m.file, new_source="def (:\n"))
    assert isinstance(result, NoSafeFix) and "does not parse" in result.reason


def test_edit_that_changes_nothing_is_refused(project):
    same = (project / "app.py").read_text()
    result = run_scripted(project, lambda m: Edit(file=m.file, new_source=same))
    assert isinstance(result, NoSafeFix) and "changes nothing" in result.reason


def test_edit_that_misses_the_targeted_lines_is_refused(project):
    src = (project / "app.py").read_text()
    result = run_scripted(project, lambda m: Edit(file=m.file, new_source=src.replace("Legitimate use", "Normal use")))
    assert isinstance(result, NoSafeFix) and "did not change the targeted code" in result.reason


def test_postcondition_failure_is_refused(project):
    src = (project / "app.py").read_text()
    result = run_scripted(project, lambda m: Edit(file=m.file, new_source=src.replace('os.system(f"echo pinging {host}")', 'os.system("echo pinging " + host)')),
                          post=["still dangerous"])
    assert isinstance(result, NoSafeFix) and "postcondition failed: still dangerous" in result.reason


@pytest.mark.parametrize("target", ["../escape.py", "/etc/passwd", "a/../../b.py", ""])
def test_edit_to_unsafe_paths_is_refused(project, target):
    src = (project / "app.py").read_text().replace('os.system(f"echo pinging {host}")', 'os.system("echo pinging " + host)')
    result = run_scripted(project, lambda m: Edit(file=m.file, new_source=src, extra_files={target: "x = 1\n"}))
    assert isinstance(result, NoSafeFix)
    assert "unsafe path" in result.reason or "outside the project" in result.reason


def test_edit_that_cannot_be_written_back_in_its_encoding_is_refused(project):
    src = (project / "app.py").read_text().replace('os.system(f"echo pinging {host}")', 'os.system("echo " + host)') + "# ☃\n"
    result = run_scripted(project, lambda m: Edit(file=m.file, new_source=src, encoding="ascii"))
    assert isinstance(result, NoSafeFix) and "cannot be written back" in result.reason


def test_extra_files_are_part_of_one_whole_diff(project):
    src = (project / "app.py").read_text().replace('os.system(f"echo pinging {host}")', 'os.system("echo " + host)')
    result = run_scripted(project, lambda m: Edit(file=m.file, new_source=src,
                                                  extra_files={"pkg/new_helper.py": "VALUE = 1\n"}))
    assert isinstance(result, FixProposal)
    assert result.files == ["app.py", "pkg/new_helper.py"]
    assert "--- /dev/null\n+++ b/pkg/new_helper.py" in result.diff
    assert result.diff.index("a/app.py") < result.diff.index("pkg/new_helper.py")
    copy = project.parent / "applied"
    shutil.copytree(project, copy)
    result.apply_to(copy)
    assert (copy / "pkg" / "new_helper.py").read_text() == "VALUE = 1\n"
    result.restore(copy)
    assert not (copy / "pkg" / "new_helper.py").exists()


def test_crlf_bom_file_survives_the_engine_roundtrip(tmp_path):
    root = tmp_path / "crlf"
    raw = ("﻿import os\r\n\r\ndef f(h):\r\n    os.system(f\"cat {h}\")  # c\r\n").encode("utf-8")
    write_project(root, {"app.py": raw})
    proposal = FixEngine().propose(root, make_descriptor("app.py", 4, "os.system"))
    assert isinstance(proposal, FixProposal)
    new = proposal.new_contents["app.py"]
    assert new.startswith(b"\xef\xbb\xbf") and b"\n" not in new.replace(b"\r\n", b"")
    # the diff never loses carriage returns
    assert "\r\n" in proposal.diff
