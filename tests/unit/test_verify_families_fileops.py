"""Tests for the file-operation family verifier: per-operation plans (write / delete / mkdir / symlink /
cookie-jar / read delegation), harmlessness (everything stays below the per-run canary directory), controls
with their own state, ``precheck`` seeding and ``evaluate`` (positive cases and false-verification
negatives)."""
from __future__ import annotations

from typing import List, Optional

from pyspector.verify.families import base as families_base
from pyspector.verify.families.fileops import (
    FileOpsVerifier,
    cookie_file_content,
    load_error_paths,
)
from pyspector.verify.models import ExploitPlan
from pyspector.verify.sandbox.base import HttpResult

# the helpers of the path tests (same directory): descriptors, fake app/adapter, fake sandbox
from test_verify_families_path import (  # noqa: E402
    CANARY,
    FakeRunningApp,
    eval_ctx,
    make_ctx,
    make_descriptor,
    observation,
    project,
)

V = FileOpsVerifier()


def plans_for(tmp_path, source: str, call: str, *, flow: str = "join", receiver: bool = False,
              index: Optional[int] = 0, marker: Optional[str] = None, limit: int = 8, rule: str = "PATH813",
              family: str = "file-operation", verifier: str = "fileops") -> List[ExploitPlan]:
    root = project(tmp_path, source)
    d = make_descriptor(source, call, marker=marker, index=index, receiver=receiver, flow=flow, rule=rule,
                        family=family, verifier=verifier)
    ctx = make_ctx(d, root, limit=limit)
    return V.build_plans(ctx)


def all_paths(plan: ExploitPlan) -> List[str]:
    p = plan.oracle.params
    paths = [p.get("target_path"), p.get("receipt_path"), p.get("marker_path")]
    paths += [e["path"] for e in p.get("seed", [])]
    for ctl in (p.get("controls") or {}).values():
        paths += [ctl.get("target_path"), ctl.get("receipt_path")] + [e["path"] for e in ctl.get("seed", [])]
    return [x for x in paths if x]


def assert_harmless(plan: ExploitPlan) -> None:
    for path in all_paths(plan):
        assert path.startswith(CANARY + "/") and ".." not in path.split("/")
    assert plan.request.method == "GET"
    assert plan.oracle.kind == "canary-file"
    assert plan.oracle.params["canary_dir"] == CANARY
    assert any(c.kind == "negative" for c in plan.controls) and any(c.kind == "legitimate" for c in plan.controls)
    first = plan.oracle.params["tokens"][0]
    assert first in plan.request.query["name"][0]          # the path token is inside the dangerous value


WRITE = "from pathlib import Path\nROOT = Path('up')\ndef f(name):\n    (ROOT / name).write_text('x')\n"
APPEND = ("import os\ndef f(name):\n    with open(os.path.join('logs', name + '.log'), 'a') as fh:\n"
          "        fh.write('x')\n")
UNLINK = "from pathlib import Path\nROOT = Path('t')\ndef f(name):\n    (ROOT / name).unlink()\n"
RMTREE = "import shutil, os\ndef f(name):\n    shutil.rmtree(os.path.join('t', name))\n"
RMDIR = "import os\ndef f(name):\n    os.rmdir(os.path.join('t', name))\n"
MKDIR = "import os\ndef f(name):\n    os.makedirs(os.path.join('d', name))\n"
SYM_SRC = "import os\ndef f(t):\n    os.symlink(t, 'links/current')\n"
SYM_DST = "import os\ndef f(t):\n    os.symlink('/etc/hostname', os.path.join('links', t))\n"
COOKIE = "from http.cookiejar import MozillaCookieJar\nimport os\ndef f(n):\n    MozillaCookieJar(os.path.join('j', n))\n"
LWP = "from http.cookiejar import LWPCookieJar\ndef f(n):\n    LWPCookieJar('j/' + n)\n"


# --------------------------------------------------------------------------------------------
# registry
# --------------------------------------------------------------------------------------------

def test_fileops_serves_the_three_families():
    families_base.reset_registry()
    v = families_base.get_verifier("fileops")
    assert v is not None and set(v.families) == {"file-operation", "symlink", "cookie-file"}
    for rule, family in (("PATH813", "file-operation"), ("SYMLINK816", "symlink"), ("COOKIE_FILE001", "cookie-file")):
        d = make_descriptor("x = open(p)\n", "open", family=family, rule=rule, verifier="fileops")
        assert families_base.verifier_for(d).id == "fileops"


# --------------------------------------------------------------------------------------------
# write
# --------------------------------------------------------------------------------------------

def test_write_plan_targets_a_fresh_canary_file(tmp_path):
    plans = plans_for(tmp_path, WRITE, "write_text", receiver=True, flow="direct")
    assert plans[0].shape["payload"] == "absolute" and plans[0].shape["op"] == "write"
    for plan in plans:
        assert_harmless(plan)
        p = plan.oracle.params
        assert p["mode"] == "write" and p["seed"] == []                 # nothing is created by the harness
        assert p["target_path"].endswith("_w")
        ctl = p["controls"]["negative"]
        assert ctl["target_path"] != p["target_path"] and ctl["tokens"][0] != p["tokens"][0]


def test_write_plan_with_literal_suffix_names_the_file_with_it(tmp_path):
    plans = plans_for(tmp_path, APPEND, "open", marker="open(")
    p = plans[0].oracle.params
    assert p["mode"] == "write" and p["target_path"].endswith("_w.log")
    assert not plans[0].request.query["name"][0].endswith(".log")


def test_write_below_an_attacker_directory_seeds_the_parent(tmp_path):
    src = "import os\ndef f(name):\n    open(os.path.join('up', name, 'index.html'), 'w')\n"
    plans = plans_for(tmp_path, src, "open", marker="open(")
    p = plans[0].oracle.params
    assert p["target_path"].endswith("_w/index.html")
    assert p["seed"] == [{"path": p["target_path"].rsplit("/", 1)[0], "dir": True}]


def test_write_evaluate_positive_and_negatives(tmp_path):
    plan = plans_for(tmp_path, WRITE, "write_text", receiver=True, flow="direct")[0]
    target = plan.oracle.params["target_path"]
    assert V.evaluate(eval_ctx(plan, FakeRunningApp({target: b"x"}), observation=observation())).effect_observed
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp({}), observation=observation())).effect_observed
    # the file exists but the probe never saw the planned sink with this token: not this request's doing
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp({target: b"x"}), observation=None)).effect_observed
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp({target: b"x"}),
                                   observation=observation(carries=False))).effect_observed
    # a 200 with the payload echoed is not an effect
    echo = HttpResult(status=200, body=target.encode())
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp({}), [echo], observation())).effect_observed


def test_write_precheck_refuses_a_stale_target(tmp_path):
    plan = plans_for(tmp_path, WRITE, "write_text", receiver=True, flow="direct")[0]
    run = FakeRunningApp({plan.oracle.params["target_path"]: b"stale"})
    assert "already exists" in V.precheck(eval_ctx(plan, run))
    ctl_target = plan.oracle.params["controls"]["negative"]["target_path"]
    run2 = FakeRunningApp({ctl_target: b"stale"})
    assert "already exists" in V.precheck(eval_ctx(plan, run2))
    assert V.precheck(eval_ctx(plan, FakeRunningApp())) is None


def test_control_evaluation_uses_its_own_target_so_exploit_state_cannot_fail_it(tmp_path):
    plan = plans_for(tmp_path, WRITE, "write_text", receiver=True, flow="direct")[0]
    exploit_target = plan.oracle.params["target_path"]
    ctl = plan.controls[0]
    run = FakeRunningApp({exploit_target: b"x"})            # created by the exploit request earlier
    assert not V.evaluate(eval_ctx(plan, run, control=ctl)).effect_observed
    run.files[plan.oracle.params["controls"]["negative"]["target_path"]] = b"x"
    assert V.evaluate(eval_ctx(plan, run, control=ctl)).effect_observed       # a benign value that writes IS a failure


# --------------------------------------------------------------------------------------------
# delete
# --------------------------------------------------------------------------------------------

def test_delete_plan_seeds_victims_with_a_receipt(tmp_path):
    plan = plans_for(tmp_path, UNLINK, "unlink", receiver=True, flow="direct")[0]
    assert_harmless(plan)
    p = plan.oracle.params
    paths = {e["path"] for e in p["seed"]}
    assert p["target_path"] in paths and p["receipt_path"] in paths
    ctl = p["controls"]["negative"]
    assert ctl["target_path"] not in paths and ctl["receipt_path"] != p["receipt_path"]
    run = FakeRunningApp()
    assert V.precheck(eval_ctx(plan, run)) is None
    # exploit AND control victims exist now (controls run without their own precheck)
    assert p["target_path"] in run.files and ctl["target_path"] in run.files and ctl["receipt_path"] in run.files


def test_delete_evaluate_requires_the_receipt_and_a_missing_victim(tmp_path):
    plan = plans_for(tmp_path, UNLINK, "unlink", receiver=True, flow="direct")[0]
    p = plan.oracle.params
    seeded = FakeRunningApp()
    V.precheck(eval_ctx(plan, seeded))
    assert not V.evaluate(eval_ctx(plan, seeded, observation=observation())).effect_observed      # victim intact
    del seeded.files[p["target_path"]]
    assert V.evaluate(eval_ctx(plan, seeded, observation=observation())).effect_observed          # removed
    # a victim that was never seeded (no receipt) can never "have been deleted"
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), observation=observation())).effect_observed


def test_rmtree_and_rmdir_use_a_tree_and_an_empty_dir(tmp_path):
    tree = plans_for(tmp_path, RMTREE, "shutil.rmtree", marker="rmtree")[0].oracle.params
    assert any(e["path"].endswith("keep.txt") for e in tree["seed"])
    assert not tree["target_path"].endswith("keep.txt")
    empty = plans_for(tmp_path, RMDIR, "os.rmdir", marker="rmdir")[0].oracle.params
    assert {"path": empty["target_path"], "dir": True} in empty["seed"]


# --------------------------------------------------------------------------------------------
# mkdir
# --------------------------------------------------------------------------------------------

def test_mkdir_plan_and_evaluate(tmp_path):
    plan = plans_for(tmp_path, MKDIR, "os.makedirs", marker="makedirs")[0]
    assert_harmless(plan)
    p = plan.oracle.params
    assert p["mode"] == "mkdir" and p["target_path"].endswith("_dir")
    run = FakeRunningApp()
    run.dirs.add(p["target_path"])
    assert V.evaluate(eval_ctx(plan, run, observation=observation())).effect_observed
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), observation=observation())).effect_observed


# --------------------------------------------------------------------------------------------
# symlink
# --------------------------------------------------------------------------------------------

def test_symlink_with_attacker_target_seeds_a_secret_and_reads_the_link_back(tmp_path):
    plan = plans_for(tmp_path, SYM_SRC, "os.symlink", flow="direct", rule="SYMLINK816", family="symlink")[0]
    assert_harmless(plan)
    p = plan.oracle.params
    assert p["role"] == "src" and p["link_path"] == "links/current"
    assert p["seed"] == [{"path": p["target_path"], "content": p["secret"] + "\n"}]
    run = FakeRunningApp({"links/current": (p["secret"] + "\n").encode()})      # a link resolving to the secret
    assert V.evaluate(eval_ctx(plan, run, observation=observation())).effect_observed
    wrong = FakeRunningApp({"links/current": b"something else"})
    assert not V.evaluate(eval_ctx(plan, wrong, observation=observation())).effect_observed
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), observation=observation())).effect_observed


def test_symlink_precheck_refuses_a_preexisting_link(tmp_path):
    plan = plans_for(tmp_path, SYM_SRC, "os.symlink", flow="direct", rule="SYMLINK816", family="symlink")[0]
    run = FakeRunningApp({"links/current": b"old"})
    assert "already exists" in V.precheck(eval_ctx(plan, run))


def test_symlink_control_never_matches_the_exploit_secret(tmp_path):
    plan = plans_for(tmp_path, SYM_SRC, "os.symlink", flow="direct", rule="SYMLINK816", family="symlink")[0]
    p = plan.oracle.params
    run = FakeRunningApp({"links/current": (p["secret"] + "\n").encode()})      # left behind by the exploit
    assert not V.evaluate(eval_ctx(plan, run, control=plan.controls[0])).effect_observed


def test_symlink_destination_is_derived_from_the_audit_event_when_not_static(tmp_path):
    src = "import os\ndef f(t):\n    os.symlink(t, os.path.join(BASE, 'links', 'current'))\n"
    plan = plans_for(tmp_path, src, "os.symlink", flow="direct", rule="SYMLINK816", family="symlink",
                     marker="os.symlink")[0]
    p = plan.oracle.params
    assert p["link_path"] == ""
    link = "/app/links/current"
    event = {"kind": "audit", "event": "os.symlink", "file": "app.py", "line": plan.sink.line, "ts": 10.0,
             "canaries": [p["tokens"][0]], "arg": "%s %s" % (p["target_path"], link), "stack": []}
    run = FakeRunningApp({link: (p["secret"] + "\n").encode()})
    ctx = eval_ctx(plan, run, observation=observation(), events=[event])
    assert V.evaluate(ctx).effect_observed
    # no audit event -> the link location is unknown -> nothing is claimed
    assert not V.evaluate(eval_ctx(plan, run, observation=observation(), events=[])).effect_observed


def test_symlink_with_attacker_link_name_checks_the_link_exists(tmp_path):
    plan = plans_for(tmp_path, SYM_DST, "os.symlink", index=1, flow="join", rule="SYMLINK816",
                     family="symlink")[0]
    assert_harmless(plan)
    p = plan.oracle.params
    assert p["role"] == "dst" and p["target_path"].endswith("_link")
    assert V.evaluate(eval_ctx(plan, FakeRunningApp({p["target_path"]: b""}), observation=observation())).effect_observed
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), observation=observation())).effect_observed


# --------------------------------------------------------------------------------------------
# cookie jar files
# --------------------------------------------------------------------------------------------

def test_cookie_files_have_a_wrong_magic_and_carry_the_secret():
    moz = cookie_file_content("MozillaCookieJar", "pyssecret")
    lwp = cookie_file_content("http.cookiejar.LWPCookieJar", "pyssecret")
    assert not moz.startswith("# Netscape HTTP Cookie File") and "pyssecret" in moz
    assert lwp.startswith("#LWP-Cookies-INVALID") and "pyssecret" in lwp


def test_cookie_plan_seeds_a_jar_file_per_exploit_and_control(tmp_path):
    plan = plans_for(tmp_path, COOKIE, "MozillaCookieJar", flow="join", rule="COOKIE_FILE001",
                     family="cookie-file")[0]
    assert_harmless(plan)
    p = plan.oracle.params
    assert p["mode"] == "cookie" and p["seed"][0]["content"] == p["seed_content"]
    ctl = p["controls"]["negative"]
    assert ctl["seed"][0]["path"] == ctl["target_path"] != p["target_path"]
    lwp = plans_for(tmp_path, LWP, "LWPCookieJar", flow="concat", rule="COOKIE_FILE001", family="cookie-file")[0]
    assert lwp.oracle.params["seed_content"].startswith("#LWP-Cookies-INVALID")


def test_load_error_paths_parse_the_quoted_names():
    text = "http.cookiejar.LoadError: '/a/b/c' does not look like a Netscape format cookies file"
    assert load_error_paths(text) == ["/a/b/c"]
    assert load_error_paths('LoadError: "/x" does not look like a Set-Cookie3 (LWP) format file') == ["/x"]
    assert load_error_paths("nothing here") == []


def cookie_plan(tmp_path):
    return plans_for(tmp_path, COOKIE, "MozillaCookieJar", flow="join", rule="COOKIE_FILE001",
                     family="cookie-file")[0]


def test_cookie_evaluate_accepts_the_jar_load_error_for_the_harness_file(tmp_path):
    plan = cookie_plan(tmp_path)
    target = plan.oracle.params["target_path"]
    run = FakeRunningApp({target: plan.oracle.params["seed_content"].encode()})
    resp = HttpResult(status=500, body=("LoadError: '%s' does not look like a Netscape format cookies file" % target).encode())
    assert V.evaluate(eval_ctx(plan, run, [resp], observation())).effect_observed
    # the error reached only the application log
    run.log = "Traceback ...\nLoadError: %r does not look like a Netscape format cookies file\n" % target
    assert V.evaluate(eval_ctx(plan, run, [HttpResult(status=500)], observation())).effect_observed


def test_cookie_evaluate_rejects_forged_or_unresolved_paths(tmp_path):
    plan = cookie_plan(tmp_path)
    p = plan.oracle.params
    run = FakeRunningApp({p["target_path"]: p["seed_content"].encode()})
    phrase = "'%s' does not look like a Netscape format cookies file"
    # an app echoing the phrase for the relative payload (never resolved to the harness file)
    echo = HttpResult(status=400, body=(phrase % plan.request.query["name"][0].lstrip("/").replace("/", "_")).encode())
    assert not V.evaluate(eval_ctx(plan, run, [echo], observation())).effect_observed
    # a relative quoted path cannot be resolved against the app's cwd: not accepted
    rel = HttpResult(status=500, body=(phrase % ("jars/" + p["target_path"].rsplit("/", 1)[1])).encode())
    assert not V.evaluate(eval_ctx(plan, run, [rel], observation())).effect_observed
    # a genuine message but the probe never saw the planned sink
    real = HttpResult(status=500, body=(phrase % p["target_path"]).encode())
    assert not V.evaluate(eval_ctx(plan, run, [real], None)).effect_observed


def test_cookie_evaluate_save_rewrite_is_the_second_signal(tmp_path):
    plan = cookie_plan(tmp_path)
    p = plan.oracle.params
    same = FakeRunningApp({p["target_path"]: p["seed_content"].encode()})
    assert not V.evaluate(eval_ctx(plan, same, observation=observation())).effect_observed
    rewritten = FakeRunningApp({p["target_path"]: b"#LWP-Cookies-2.0\n"})
    assert V.evaluate(eval_ctx(plan, rewritten, observation=observation())).effect_observed


def test_cookie_control_does_not_read_the_exploit_log(tmp_path):
    plan = cookie_plan(tmp_path)
    p = plan.oracle.params
    log = "LoadError: %r does not look like a Netscape format cookies file" % p["target_path"]
    run = FakeRunningApp({p["target_path"]: p["seed_content"].encode()}, log=log)
    ctl = plan.controls[0]
    ctl_target = p["controls"]["negative"]["target_path"]
    run.files[ctl_target] = p["controls"]["negative"]["seed_content"].encode()
    assert not V.evaluate(eval_ctx(plan, run, [HttpResult(status=500)], None, control=ctl)).effect_observed


# --------------------------------------------------------------------------------------------
# read delegation and refusals
# --------------------------------------------------------------------------------------------

def test_read_text_findings_use_the_read_oracle(tmp_path):
    src = "from pathlib import Path\nROOT = Path('f')\ndef f(name):\n    return (ROOT / name).read_text()\n"
    plans = plans_for(tmp_path, src, "read_text", receiver=True, flow="direct")
    assert [p.oracle.kind for p in plans[:3]] == ["distinctive-system", "distinctive-system",
                                                 "response-contains"]
    plan = next(p for p in plans if p.oracle.kind == "response-contains")
    assert plan.verifier == "fileops"
    p = plan.oracle.params
    assert p["mode"] == "read"
    leak = HttpResult(status=200, body=p["secret"].encode())
    assert V.evaluate(eval_ctx(plan, FakeRunningApp(), [leak], observation())).effect_observed
    assert not V.evaluate(eval_ctx(plan, FakeRunningApp(), [HttpResult(status=404)], observation())).effect_observed


def test_render_and_unknown_sinks_are_refused(tmp_path):
    src = "def f(name):\n    return render(request, name)\n"
    d = make_descriptor(src, "render", index=1, flow="direct", rule="PATH813", family="file-operation",
                        verifier="fileops")
    ctx = make_ctx(d, project(tmp_path, src))
    assert V.build_plans(ctx) == [] and any("template" in n for n in ctx.notes)
    src2 = "def f(name):\n    return frob(name)\n"
    d2 = make_descriptor(src2, "frob", flow="direct", family="file-operation", verifier="fileops")
    ctx2 = make_ctx(d2, project(tmp_path, src2))
    assert V.build_plans(ctx2) == [] and ctx2.notes


def test_plan_limit_is_respected(tmp_path):
    assert len(plans_for(tmp_path, WRITE, "write_text", receiver=True, flow="direct", limit=2)) == 2
