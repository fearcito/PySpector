"""Tests for the dynamic-import family verifier: sink classification, static analysis of the path slot
(including ``exec_module`` fed by an earlier ``spec_from_file_location``), the harmless canary module,
plans for path loaders (strong marker proof) and name importers (attempt proof), ``precheck`` and
``evaluate`` (positive cases and false-verification negatives)."""
from __future__ import annotations

import ast
import re
from typing import List, Optional

import pytest

from pyspector.verify.families import base as families_base
from pyspector.verify.families.dynamic_import import (
    DynamicImportVerifier,
    KIND_NAME,
    KIND_PATH,
    KIND_UNKNOWN,
    analyze_import,
    import_kind,
    module_source,
)
from pyspector.verify.models import ExploitPlan
from pyspector.verify.sandbox.base import HttpResult

from test_verify_families_path import (  # noqa: E402
    CANARY,
    FakeRunningApp,
    eval_ctx,
    make_ctx,
    make_descriptor,
    observation,
    project,
)

V = DynamicImportVerifier()

LOAD = ("import importlib.util, os\nPLUGINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'plugins')\n"
        "def f(name):\n    path = os.path.join(PLUGINS, name + '.py')\n"
        "    spec = importlib.util.spec_from_file_location('p', path)\n"
        "    module = importlib.util.module_from_spec(spec)\n"
        "    spec.loader.exec_module(module)\n")
DIRECT = "import importlib.util\ndef f(path):\n    spec = importlib.util.spec_from_file_location('p', path)\n"
IMPORT_MODULE = "import importlib\ndef f(name):\n    return importlib.import_module('plugins.' + name)\n"
DUNDER = "def f(name):\n    return __import__(name)\n"


def descr(source: str, call: str, marker: Optional[str] = None, index: Optional[int] = 0, flow: str = "direct"):
    return make_descriptor(source, call, marker=marker, index=index, flow=flow, rule="IMPORT825",
                           family="dynamic-import", verifier="dynamic_import")


def plans_for(tmp_path, source: str, call: str, **kw) -> List[ExploitPlan]:
    limit = kw.pop("limit", 8)
    d = descr(source, call, **kw)
    return V.build_plans(make_ctx(d, project(tmp_path, source), limit=limit))


# --------------------------------------------------------------------------------------------
# classification / analysis
# --------------------------------------------------------------------------------------------

def test_registered_and_selected_by_family():
    families_base.reset_registry()
    assert isinstance(families_base.get_verifier("dynamic_import"), DynamicImportVerifier)
    d = descr(DUNDER, "__import__")
    assert families_base.verifier_for(d).id == "dynamic_import"


@pytest.mark.parametrize("call,kind", [
    ("importlib.util.spec_from_file_location", KIND_PATH), ("spec.loader.exec_module", KIND_PATH),
    ("exec_module", KIND_PATH), ("imp.load_source", KIND_PATH), ("runpy.run_path", KIND_PATH),
    ("importlib.import_module", KIND_NAME), ("__import__", KIND_NAME), ("runpy.run_module", KIND_NAME),
    ("django.utils.module_loading.import_string", KIND_NAME), ("os.system", KIND_UNKNOWN),
])
def test_import_kind(call, kind):
    assert import_kind(call) == kind


def test_exec_module_reads_the_path_from_the_earlier_loader_call():
    d = descr(LOAD, "exec_module", marker="exec_module", index=0, flow="join")
    info = analyze_import(d, LOAD)
    assert info.kind == KIND_PATH and info.source == "ast"
    assert info.slot.joined and info.slot.suffix == ".py"


def test_spec_from_file_location_reads_the_location_argument():
    d = descr(DIRECT, "importlib.util.spec_from_file_location", index=1)
    info = analyze_import(d, DIRECT)
    assert info.kind == KIND_PATH and not info.slot.has_prefix and info.slot.suffix == ""


def test_exec_module_without_a_loader_call_is_noted():
    src = "def f(module):\n    module.__loader__.exec_module(module)\n"
    info = analyze_import(descr(src, "exec_module", index=0), src)
    assert info.kind == KIND_PATH and any("no earlier path loader" in n for n in info.notes)


def test_name_sinks_need_no_slot_analysis():
    info = analyze_import(descr(DUNDER, "__import__"), DUNDER)
    assert info.kind == KIND_NAME


# --------------------------------------------------------------------------------------------
# the canary module
# --------------------------------------------------------------------------------------------

def test_module_source_is_harmless_and_writes_only_the_token(tmp_path):
    marker = str(tmp_path / "pys_imported.txt")
    (tmp_path / "m").mkdir()
    code = module_source(marker, "pystoken1")
    tree = ast.parse(code)
    imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert imports == {"os"}
    banned = {"subprocess", "socket", "urllib", "requests", "ctypes", "shutil"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not (names & banned) and "system" not in names and "exec" not in names and "eval" not in names
    ns: dict = {}
    exec(compile(code, "m.py", "exec"), ns)                  # importing it records the token ...
    assert (tmp_path / "pys_imported.txt").read_text() == "pystoken1\n"
    # ... and nothing is written when the marker's directory is gone
    ns2: dict = {}
    exec(compile(module_source(str(tmp_path / "gone" / "x.txt"), "t"), "m.py", "exec"), ns2)
    assert not (tmp_path / "gone").exists()


# --------------------------------------------------------------------------------------------
# path-loader plans
# --------------------------------------------------------------------------------------------

def test_path_plans_seed_a_module_and_expect_its_marker(tmp_path):
    plans = plans_for(tmp_path, LOAD, "exec_module", marker="exec_module", flow="join")
    assert plans and plans[0].shape["payload"] == "absolute" and plans[0].shape["kind"] == "path"
    for plan in plans:
        p = plan.oracle.params
        assert plan.oracle.kind == "canary-file" and p["mode"] == "import-path"
        assert p["target_path"].startswith(CANARY + "/") and p["target_path"].endswith("_mod.py")
        assert p["marker_path"].startswith(CANARY + "/") and p["marker_path"].endswith("_imported.txt")
        assert p["tokens"][0] in plan.request.query["name"][0]
        assert not plan.request.query["name"][0].endswith(".py")        # the app appends the suffix
        [entry] = p["seed"]
        assert entry["path"] == p["target_path"] and p["marker_path"] in entry["content"]
        assert p["tokens"][0] in entry["content"]
        ctl = p["controls"]["negative"]
        assert ctl["marker_path"] != p["marker_path"] and ctl["seed"][0]["path"] == ctl["target_path"]
        assert {c.kind for c in plan.controls} == {"negative", "legitimate"}


def test_path_plan_without_suffix_still_uses_a_py_file(tmp_path):
    plans = plans_for(tmp_path, DIRECT, "importlib.util.spec_from_file_location", index=1)
    assert plans[0].oracle.params["target_path"].endswith("_mod.py")
    assert plans[0].request.query["name"][0].endswith("_mod.py")      # nothing is appended by the app here


def test_path_plans_respect_limit(tmp_path):
    assert len(plans_for(tmp_path, LOAD, "exec_module", marker="exec_module", flow="join", limit=2)) == 2


def test_precheck_refuses_a_stale_marker_then_seeds(tmp_path):
    plan = plans_for(tmp_path, LOAD, "exec_module", marker="exec_module", flow="join")[0]
    p = plan.oracle.params
    assert "already exists" in V.precheck(eval_ctx(plan, FakeRunningApp({p["marker_path"]: b"old"})))
    ctl_marker = p["controls"]["negative"]["marker_path"]
    assert "already exists" in V.precheck(eval_ctx(plan, FakeRunningApp({ctl_marker: b"old"})))
    run = FakeRunningApp()
    assert V.precheck(eval_ctx(plan, run)) is None
    assert p["target_path"] in run.files and p["controls"]["negative"]["target_path"] in run.files
    assert V.precheck(eval_ctx(plan, FakeRunningApp(), control=plan.controls[0])) is None


def test_path_evaluate_positive_and_negatives(tmp_path):
    plan = plans_for(tmp_path, LOAD, "exec_module", marker="exec_module", flow="join")[0]
    p = plan.oracle.params
    token = p["tokens"][0]
    good = FakeRunningApp({p["marker_path"]: (token + "\n").encode()})
    assert V.evaluate(eval_ctx(plan, good, observation=observation())).effect_observed
    # marker present but with someone else's content
    other = FakeRunningApp({p["marker_path"]: b"nope\n"})
    assert not V.evaluate(eval_ctx(plan, other, observation=observation())).effect_observed
    # nothing happened
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), observation=observation())).effect_observed
    # marker exists (stale/other writer) but the planned loader call was never observed with the token
    assert not V.evaluate(eval_ctx(plan, good, observation=None)).effect_observed
    assert not V.evaluate(eval_ctx(plan, good, observation=observation(matched=False))).effect_observed
    # an error page naming the module path is not an effect
    echo = HttpResult(status=500, body=plan.request.query["name"][0].encode())
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), [echo], observation())).effect_observed


def test_path_control_isolation(tmp_path):
    plan = plans_for(tmp_path, LOAD, "exec_module", marker="exec_module", flow="join")[0]
    p = plan.oracle.params
    ctl = plan.controls[0]
    run = FakeRunningApp({p["marker_path"]: (p["tokens"][0] + "\n").encode()})      # exploit marker exists
    assert not V.evaluate(eval_ctx(plan, run, control=ctl)).effect_observed
    ctl_marker = p["controls"]["negative"]["marker_path"]
    run.files[ctl_marker] = (p["tokens"][1] + "\n").encode()
    assert V.evaluate(eval_ctx(plan, run, control=ctl)).effect_observed


# --------------------------------------------------------------------------------------------
# name-importer plans
# --------------------------------------------------------------------------------------------

def test_name_plans_use_an_unknown_module_name_and_no_seed(tmp_path):
    plans = plans_for(tmp_path, DUNDER, "__import__")
    assert plans and plans[0].oracle.kind == "state-differential"
    p = plans[0].oracle.params
    value = plans[0].request.query["name"][0]
    assert value == p["tokens"][0] + "_mod" and re.fullmatch(r"[a-z0-9_]+", value)
    assert "seed" not in p and "marker_path" not in p
    assert {c.kind for c in plans[0].controls} == {"negative", "legitimate"}


def name_plan(tmp_path):
    return plans_for(tmp_path, DUNDER, "__import__")[0]


def import_event(plan, token, ts=5.0):
    return {"kind": "audit", "event": "import", "file": "app.py", "line": plan.sink.line, "ts": ts,
            "canaries": [token], "arg": token + "_mod", "stack": ["app.py:%d" % plan.sink.line]}


def test_name_evaluate_import_audit_event(tmp_path):
    plan = name_plan(tmp_path)
    token = plan.oracle.params["tokens"][0]
    ctx = eval_ctx(plan, FakeRunningApp(), observation=observation(), events=[import_event(plan, token)])
    ctx.request_ts = 1.0
    assert V.evaluate(ctx).effect_observed
    # an event from before the request, or for another token, or from another line, is ignored
    old = eval_ctx(plan, FakeRunningApp(), observation=observation(), events=[import_event(plan, token, ts=0.5)])
    old.request_ts = 1.0
    assert not V.evaluate(old).effect_observed
    wrong = eval_ctx(plan, FakeRunningApp(), observation=observation(), events=[import_event(plan, "pysother")])
    wrong.request_ts = 1.0
    assert not V.evaluate(wrong).effect_observed
    moved = import_event(plan, token)
    moved["line"] = 999
    moved["stack"] = ["app.py:999"]
    far = eval_ctx(plan, FakeRunningApp(), observation=observation(), events=[moved])
    far.request_ts = 1.0
    assert not V.evaluate(far).effect_observed


def test_name_evaluate_interpreter_error_text_in_response_or_log(tmp_path):
    plan = name_plan(tmp_path)
    token = plan.oracle.params["tokens"][0]
    text = "ModuleNotFoundError: No module named '%s_mod'" % token
    in_resp = HttpResult(status=500, body=text.encode())
    assert V.evaluate(eval_ctx(plan, FakeRunningApp(), [in_resp], observation())).effect_observed
    assert V.evaluate(eval_ctx(plan, FakeRunningApp(log="Traceback\n" + text), [HttpResult(status=500)],
                               observation())).effect_observed
    # dotted package prefix: the interpreter quotes the full dotted name
    dotted = HttpResult(status=500, body=("No module named 'plugins.%s_mod'" % token).encode())
    assert V.evaluate(eval_ctx(plan, FakeRunningApp(), [dotted], observation())).effect_observed


def test_name_evaluate_false_verification_negatives(tmp_path):
    plan = name_plan(tmp_path)
    token = plan.oracle.params["tokens"][0]
    forged = HttpResult(status=500, body=("No module named '%s'" % "somethingelse").encode())
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), [forged], observation())).effect_observed
    # the payload merely echoed (no interpreter phrase)
    echo = HttpResult(status=400, body=("bad module %s_mod" % token).encode())
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), [echo], observation())).effect_observed
    # the interpreter's text is present but the planned import call was never observed (handler forges it)
    text = HttpResult(status=500, body=("No module named '%s_mod'" % token).encode())
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), [text], None)).effect_observed
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), [text], observation(carries=False))).effect_observed


def test_name_control_ignores_the_unwindowed_log(tmp_path):
    plan = name_plan(tmp_path)
    token = plan.oracle.params["tokens"][0]
    log = "No module named '%s_mod'" % token             # the exploit request logged this earlier
    run = FakeRunningApp(log=log)
    ctl = plan.controls[0]
    assert not V.evaluate(eval_ctx(plan, run, [HttpResult(status=404)], None, control=ctl)).effect_observed
    # ... but the control's own response naming the EXPLOIT token would be a failure
    bad = HttpResult(status=500, body=("No module named '%s_mod'" % token).encode())
    assert V.evaluate(eval_ctx(plan, run, [bad], None, control=ctl)).effect_observed


def test_unknown_sinks_are_refused(tmp_path):
    src = "def f(name):\n    return frob(name)\n"
    d = descr(src, "frob")
    ctx = make_ctx(d, project(tmp_path, src))
    assert V.build_plans(ctx) == [] and ctx.notes
