"""Regression tests for the fixer review findings (recipe preconditions, proof of controls, tests runner,
diff round trip, operator refusals)."""
from __future__ import annotations

import pytest

from pyspector.fix.engine import FixCandidate, FixEngine, FixProposal
from pyspector.fix.operators.base import NoSafeFix
from test_fix_support import line_of, make_descriptor, write_project


class Recipes:
    def __init__(self, *candidates):
        self.candidates = list(candidates)

    def fix_candidates(self, descriptor):
        return list(self.candidates)


def _propose(tmp_path, source, marker, *, family, call, arg_index, candidate=None, arg_keyword=None):
    root = write_project(tmp_path / "proj", {"app.py": source})
    text = (root / "app.py").read_text()
    descriptor = make_descriptor("app.py", line_of(text, marker), call, family=family, arg_index=arg_index,
                                  arg_keyword=arg_keyword)
    recipes = Recipes(candidate) if candidate is not None else None
    return FixEngine().propose(root, descriptor, None, recipes)


# -- recipe preconditions are enforced --------------------------------------------------------

ATTR_RECIPE = FixCandidate("dynamic-attribute-allowlist", {"policy": "public-names", "exclude_sensitive": True},
                           "d1932ca5ed7b751d", "stable",
                           deferred_preconditions=("allowlist-derivable-from-code",))
EVAL_RECIPE = FixCandidate("safe-parse-instead-of-eval", {"parser": "literal", "strict_types": True},
                           "0e8f17decf567ab2", "stable", deferred_preconditions=("value-type-inferable",))


@pytest.mark.parametrize("source", [
    "import os\n\n\ndef f(name, a):\n    return getattr(os, name)(a)  # sink\n",
    "import subprocess\n\n\ndef f(name, a):\n    return getattr(subprocess, name)(a)  # sink\n",
    "import sys\n\n\ndef f(name):\n    return getattr(sys.modules['os'], name)  # sink\n",
])
def test_public_names_recipe_cannot_fix_getattr_on_a_module(tmp_path, source):
    result = _propose(tmp_path, source, "# sink", family="dynamic-attribute", call="getattr", arg_index=1,
                      candidate=ATTR_RECIPE)
    assert isinstance(result, NoSafeFix), getattr(result, "diff", None)


def test_public_names_policy_itself_refuses_a_called_result_and_modules(tmp_path):
    # even without the engine's precondition check (explicit operator parameters)
    from pyspector.fix.registry import default_registry

    for source in ("import os\n\n\ndef f(n, a):\n    return getattr(os, n)(a)  # sink\n",
                   "class C:\n    pass\n\n\ndef f(o, n, a):\n    return getattr(o, n)(a)  # sink\n"):
        root = write_project(tmp_path / ("p%d" % hash(source)), {"app.py": source})
        text = (root / "app.py").read_text()
        d = make_descriptor("app.py", line_of(text, "# sink"), "getattr", family="dynamic-attribute", arg_index=1)
        from pyspector.fix.operators.base import build_context
        ctx = build_context(root, d, {})
        op = default_registry().get("dynamic-attribute-allowlist")
        match = op.match(ctx)
        with pytest.raises(NoSafeFix):
            op.apply(match, {"policy": "public-names"})


def test_public_names_recipe_uses_the_stricter_derived_allowlist(tmp_path):
    source = ("class C:\n    x = 1\n\n\nc = C()\n\n\ndef f(k):\n    return getattr(c, k)  # sink\n")
    result = _propose(tmp_path, source, "# sink", family="dynamic-attribute", call="getattr", arg_index=1,
                      candidate=ATTR_RECIPE)
    assert isinstance(result, FixProposal)
    assert '_safe_getattr(("x",), c, k)' in result.new_contents["app.py"].decode()   # not (None, ...)


def test_public_names_without_derivable_allowlist_is_refused_by_the_recipe_precondition(tmp_path):
    source = ("class O:\n    def __init__(self):\n        self.title = 'T'\n\n\n"
              "def read(k):\n    return getattr(O(), k, 'n/a')  # sink\n")
    result = _propose(tmp_path, source, "# sink", family="dynamic-attribute", call="getattr", arg_index=1,
                      candidate=ATTR_RECIPE)
    assert isinstance(result, NoSafeFix) and "allowlist-derivable-from-code" in result.reason


def test_literal_parser_recipe_cannot_override_the_calculator_refusal(tmp_path):
    source = "def calc(expr):\n    return str(eval(expr))  # sink\n"
    native = _propose(tmp_path / "n", source, "# sink", family="code-injection", call="eval", arg_index=0)
    assert isinstance(native, NoSafeFix)                               # the native contract refuses it
    with_recipe = _propose(tmp_path / "r", source, "# sink", family="code-injection", call="eval", arg_index=0,
                           candidate=EVAL_RECIPE)
    assert isinstance(with_recipe, NoSafeFix)


# -- recipe parameters are validated semantically ----------------------------------------------

def _fix_with(tmp_path, source, marker, family, call, arg_index, operator, params):
    from pyspector.fix.operators.base import build_context
    from pyspector.fix.registry import default_registry

    root = write_project(tmp_path / "p", {"app.py": source})
    text = (root / "app.py").read_text()
    d = make_descriptor("app.py", line_of(text, marker), call, family=family, arg_index=arg_index)
    op = default_registry().get(operator)
    match = op.match(build_context(root, d, {}))
    assert match is not None
    return op.apply(match, default_registry().validate_params(operator, params))


@pytest.mark.parametrize("classes", [["os.system"], ["posix.system"], ["builtins.eval"], ["subprocess.Popen"],
                                     ["builtins.getattr"], ["builtins.__import__"], ["pickle.loads"],
                                     ["collections.__reduce__"]])
def test_pickle_allowlist_refuses_gadget_classes(tmp_path, classes):
    src = "import pickle\n\n\ndef load(data):\n    return pickle.loads(data)  # sink\n"
    with pytest.raises(NoSafeFix):
        _fix_with(tmp_path, src, "# sink", "deserialization", "pickle.loads", 0, "safe-deserialization",
                  {"allowed_classes": classes})


def test_pickle_allowlist_still_accepts_data_classes(tmp_path):
    src = "import pickle\n\n\ndef load(data):\n    return pickle.loads(data)  # sink\n"
    out = _fix_with(tmp_path, src, "# sink", "deserialization", "pickle.loads", 0, "safe-deserialization",
                    {"allowed_classes": ["collections.OrderedDict", "datetime.datetime"]})
    assert "OrderedDict" in out.new_source


@pytest.mark.parametrize("hosts", [[".com"], ["com"], [".co.uk"], ["169.254.169.254"], ["127.0.0.1"], ["localhost"],
                                   [".internal"], ["10.0.0.1"], ["metadata.google.internal"]])
def test_ssrf_allowlist_refuses_overbroad_or_internal_hosts(tmp_path, hosts):
    src = "import requests\n\n\ndef f(u):\n    return requests.get(u)  # sink\n"
    with pytest.raises(NoSafeFix):
        _fix_with(tmp_path, src, "# sink", "ssrf", "requests.get", 0, "ssrf-destination-policy",
                  {"allowed_hosts": hosts})


@pytest.mark.parametrize("hosts", [[".com"], ["com"], [".co.uk"]])
def test_redirect_allowlist_refuses_tlds_and_public_suffixes(tmp_path, hosts):
    src = ("from flask import redirect, request\n\n\ndef go():\n"
           "    return redirect(request.args['next'])  # sink\n")
    with pytest.raises(NoSafeFix):
        _fix_with(tmp_path, src, "# sink", "open-redirect", "redirect", 0, "redirect-destination-policy",
                  {"allowed_hosts": hosts})


@pytest.mark.parametrize("modules", [["os"], ["subprocess"], ["builtins"], ["importlib.util"]])
def test_import_allowlist_refuses_system_modules(tmp_path, modules):
    src = "import importlib\n\n\ndef load(name):\n    return importlib.import_module(name)  # sink\n"
    with pytest.raises(NoSafeFix):
        _fix_with(tmp_path, src, "# sink", "dynamic-import", "importlib.import_module", 0, "import-allowlist",
                  {"allowed": modules})


# -- the project's tests are never silently skipped ---------------------------------------------

PYTEST_STYLE = {
    "app.py": "def double(x):\n    return x * 2\n",
    "tests/test_app.py": "import sys\nsys.path.insert(0, '.')\nfrom app import double\n\n\ndef test_double():\n    assert double(2) == 5\n",
}


def test_pytest_style_tests_without_a_runner_are_inconclusive_not_no_tests(tmp_path):
    from test_fix_tests_runner import NoPytest
    from pyspector.fix.tests_runner import TestsRunner

    write_project(tmp_path, PYTEST_STYLE)
    out = TestsRunner(NoPytest(), timeout_s=120).run(tmp_path, ["app.py"])
    assert out.inconclusive and out.tests_detected and not out.no_tests and out.passed is None


def test_pytest_style_tests_with_only_unittest_collection_are_inconclusive(tmp_path):
    from test_fix_tests_runner import NoPytest
    from pyspector.fix.tests_runner import TestsRunner

    files = dict(PYTEST_STYLE)
    files["test_marker.py"] = "def test_x():\n    assert False\n"       # unittest discovery runs 0 tests
    write_project(tmp_path, files)
    out = TestsRunner(NoPytest(), timeout_s=120).run(tmp_path, ["app.py"])
    assert out.inconclusive and not out.no_tests


def test_proof_is_unproven_when_the_tests_could_not_run(tmp_path):
    """Step 3 of the sandwich: a failing suite that was never executed must not read as 'no tests found'."""
    from pyspector.fix.engine import FixProposal
    from pyspector.fix.proof import ReplayOutcome, prove_fix
    from pyspector.fix.tests_runner import TestOutcome
    from pyspector.verify.models import (ControlResult, ControlSpec, ExploitPlan, OracleSpec, RequestSpec,
                                         SinkTarget, VerificationResult)

    root = write_project(tmp_path / "p", {"app.py": "x = 1\n"})
    plan = ExploitPlan(plan_id="p", finding_id="f", family="command-injection", verifier="command", framework="x",
                       sink=SinkTarget(sink_id="s", file="app.py", line=1, call="os.system"),
                       request=RequestSpec(path="/"),
                       controls=[ControlSpec(name="negative", kind="negative", request=RequestSpec(path="/"))],
                       oracle=OracleSpec(kind="canary-file", params={}))
    verification = VerificationResult(finding_id="f", outcome="verified", plan=plan)
    proposal = FixProposal(finding_id="f", operator="op", params={}, edits=[], diff="d", file="app.py",
                           files=["app.py"], originals={"app.py": b"x = 1\n"}, new_contents={"app.py": b"x = 2\n"})

    class Runner:
        def run(self, tree, plan, descriptor):
            return ReplayOutcome(effect_observed=False, controls=[ControlResult(name="negative", kind="negative",
                                                                                passed=True)])

    class Unrunnable:
        def run(self, tree, files):
            return TestOutcome(ran=False, passed=None, inconclusive=True, tests_detected=True, summary="pytest missing")

    class FirstRuns(Runner):
        calls = 0

        def run(self, tree, plan, descriptor):
            FirstRuns.calls += 1
            return ReplayOutcome(effect_observed=FirstRuns.calls == 1, controls=[
                ControlResult(name="negative", kind="negative", passed=True)])

    fix = prove_fix(root, make_descriptor("app.py", 1, "os.system"), verification, proposal, FirstRuns(), Unrunnable())
    assert fix.outcome == "unproven" and "could not be run" in fix.reason


# -- the published diff must apply to the original bytes ----------------------------------------

@pytest.mark.parametrize("name,data", [
    ("lone-cr", b"import os\n\n\ndef f(h):\n    # note\rmore\n    return os.system('echo ' + h)  # sink\n"),
    ("latin1", "# -*- coding: latin-1 -*-\nimport os\n\n\ndef f(h):\n    x = 'caf\xe9'\n"
               "    return os.system('echo ' + h)  # sink\n".encode("latin-1")),
])
def test_a_proposal_for_a_file_whose_diff_cannot_apply_is_refused(tmp_path, name, data):
    root = tmp_path / "p"
    root.mkdir()
    (root / "app.py").write_bytes(data)
    text = data.decode("latin-1")
    d = make_descriptor("app.py", line_of(text, "# sink"), "os.system")
    result = FixEngine().propose(root, d)
    assert isinstance(result, NoSafeFix), (name, getattr(result, "diff", None))


def test_a_normal_crlf_file_still_gets_an_applying_diff(tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    (root / "app.py").write_bytes(b"import os\r\n\r\n\r\ndef f(h):\r\n    return os.system('echo ' + h)  # sink\r\n")
    d = make_descriptor("app.py", 5, "os.system")
    assert isinstance(FixEngine().propose(root, d), FixProposal)


# -- parameterized-sql-query refuses constructs it would silently change ---------------------

@pytest.mark.parametrize("stmt", [
    'cur.execute(f"SELECT id FROM t WHERE id IN ({ids})")',
    'cur.execute("SELECT id FROM t WHERE id IN (%s)" % ",".join(ids))',
    'cur.execute("SELECT id FROM t WHERE name = " + repr(name))',
    'cur.execute("SELECT id FROM t WHERE name = \'" + name.replace("\'", "\'\'") + "\'")',
    'cur.execute("SELECT id FROM t WHERE name = " + escape_string(name))',
])
def test_sql_param_refuses_behaviour_changing_rewrites(tmp_path, stmt):
    src = "import sqlite3\n\n\ndef f(cur, ids, name):\n    %s  # sink\n" % stmt
    result = _propose(tmp_path, src, "# sink", family="sql-injection", call="cur.execute", arg_index=0)
    assert isinstance(result, NoSafeFix), getattr(result, "diff", None)
    assert "placeholder style" not in result.reason       # refused for the construct, not for a missing driver


def test_sql_param_still_binds_plain_values_and_multi_item_in_lists(tmp_path):
    for stmt in ('cur.execute(f"SELECT id FROM t WHERE name = \'{name}\'")',
                 'cur.execute("SELECT id FROM t WHERE id IN (%s, %s)" % (name, name))'):
        src = "import sqlite3\n\n\ndef f(cur, name):\n    %s  # sink\n" % stmt
        assert isinstance(_propose(tmp_path / str(abs(hash(stmt))), src, "# sink", family="sql-injection",
                                   call="cur.execute", arg_index=0), FixProposal)


# -- canonical-root-confinement refuses meaningless base directories ------------------------------

@pytest.mark.parametrize("base_decl", [
    "BASE = '/'", "BASE = ''", "BASE = '.'", "BASE = '/var'", "BASE = '/etc'", "BASE = '/home'",
    "BASE = os.sep", "BASE = os.getcwd()", "BASE = os.path.expanduser('~')", "BASE = os.path.expanduser('~/docs')",
    "BASE = str(Path.home())", "BASE = Path('/')", "BASE = os.environ.get('DATA_DIR', '/')",
])
def test_path_confine_refuses_meaningless_bases(tmp_path, base_decl):
    src = ("import os\nfrom pathlib import Path\n\n%s\n\n\ndef read(name):\n"
           "    return open(os.path.join(BASE, name)).read()  # sink\n" % base_decl)
    result = _propose(tmp_path, src, "# sink", family="path-traversal", call="open", arg_index=0)
    assert isinstance(result, NoSafeFix), (base_decl, getattr(result, "diff", None))
    assert "base directory" in result.reason, (base_decl, result.reason)


@pytest.mark.parametrize("base_decl", [
    "BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'docs')", "BASE = '/srv/app/docs'",
    "BASE = os.environ.get('DOCS_DIR', '/srv/app/docs')",
])
def test_path_confine_still_accepts_real_bases(tmp_path, base_decl):
    src = ("import os\nfrom pathlib import Path\n\n%s\n\n\ndef read(name):\n"
           "    return open(os.path.join(BASE, name)).read()  # sink\n" % base_decl)
    assert isinstance(_propose(tmp_path, src, "# sink", family="path-traversal", call="open", arg_index=0),
                      FixProposal)


# -- context-aware-escaping refuses contexts where entity escaping is not a fix --------------------

@pytest.mark.parametrize("html", [
    "'<a onclick=\"go(\\'' + name + '\\')\">x</a>'",
    "'<input value=' + name + '>'",
    "'<a href=\"' + name + '\">x</a>'",
    "'<p style=\"color:' + name + '\">x</p>'",
    "'<script>var x = ' + name + ';</script>'",
    "'<' + name + ' class=a>'",
    "'<img src=\"' + name + '\">'",
])
def test_escape_refuses_unsafe_html_contexts(tmp_path, html):
    src = ("from flask import request\nfrom markupsafe import Markup\n\n\ndef page():\n"
           "    name = request.args['n']\n    return Markup(%s)  # sink\n" % html)
    result = _propose(tmp_path, src, "# sink", family="xss", call="Markup", arg_index=0)
    assert isinstance(result, NoSafeFix), (html, getattr(result, "diff", None))
    assert "context" in result.reason, (html, result.reason)


@pytest.mark.parametrize("html", [
    "'<p>' + name + '</p>'",
    "'<a title=\"' + name + '\">x</a>'",
    "'<div class=\"a\"><b>' + name + '</b></div>'",
])
def test_escape_still_fixes_text_and_plain_attribute_contexts(tmp_path, html):
    src = ("from flask import request\nfrom markupsafe import Markup\n\n\ndef page():\n"
           "    name = request.args['n']\n    return Markup(%s)  # sink\n" % html)
    assert isinstance(_propose(tmp_path, src, "# sink", family="xss", call="Markup", arg_index=0), FixProposal)


# -- framework-password-hashing: plaintext comparison detection is not only name based ------------------

PW_STORE = ("from flask import Flask\n\n\ndef register(u, pw):\n    User.objects.create(username=u, password=pw)"
            "  # sink\n\n\n")


@pytest.mark.parametrize("login", [
    "def login(db, u, given):\n    row = db.execute('SELECT password FROM users WHERE name = ?', (u,)).fetchone()\n"
    "    return row[0] == given\n",
    "import hmac\n\n\ndef login(db, u, given):\n"
    "    stored = db.execute('SELECT password FROM users WHERE name = ?', (u,)).fetchone()[0]\n"
    "    return hmac.compare_digest(stored, given)\n",
    "def login(db, name, pw):\n    return db.execute('SELECT 1 FROM users WHERE name = ? AND password IN (?)', (name, pw))\n",
    "def login(user, pw):\n    return user.pw == pw\n",
])
def test_password_hashing_refuses_more_plaintext_login_shapes(tmp_path, login):
    result = _propose(tmp_path, PW_STORE + login, "# sink", family="plaintext-password",
                      call="User.objects.create", arg_index=None, arg_keyword="password")
    assert isinstance(result, NoSafeFix) and "plaintext password comparison" in result.reason, result


def test_password_hashing_still_fixes_a_store_without_any_comparison(tmp_path):
    result = _propose(tmp_path, PW_STORE, "# sink", family="plaintext-password", call="User.objects.create",
                      arg_index=None, arg_keyword="password")
    assert isinstance(result, FixProposal), result


# -- orm-field-allowlist never derives sensitive fields -------------------------------------------

ORM_MODEL = ("from django.db import models\n\n\nclass Book(models.Model):\n    title = models.CharField(max_length=10)\n"
             "    author = models.CharField(max_length=10)\n%s\n\n\ndef listing(key):\n"
             "    return Book.objects.order_by(key)  # sink\n")


def test_orm_derived_allowlist_excludes_sensitive_fields(tmp_path):
    src = ORM_MODEL % ("    password_hash = models.CharField(max_length=64)\n    is_staff = models.BooleanField()")
    result = _propose(tmp_path, src, "# sink", family="orm-injection", call="Book.objects.order_by", arg_index=0)
    assert isinstance(result, FixProposal), result
    code = result.new_contents["app.py"].decode()
    assert "title" in code and "author" in code
    assert "password_hash" not in code.split("def listing")[1] and "is_staff" not in code.split("def listing")[1]


def test_orm_refuses_a_model_with_only_sensitive_fields(tmp_path):
    src = ("from django.db import models\n\n\nclass Secret(models.Model):\n    api_key = models.CharField(max_length=9)\n"
           "    password_hash = models.CharField(max_length=9)\n\n\ndef listing(key):\n"
           "    return Secret.objects.order_by(key)  # sink\n")
    result = _propose(tmp_path, src, "# sink", family="orm-injection", call="Secret.objects.order_by", arg_index=0)
    assert isinstance(result, NoSafeFix) and "sensitive" in result.reason


def test_a_bom_file_gets_a_diff_that_really_applies_with_git(tmp_path):
    import shutil
    import subprocess

    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    root = tmp_path / "p"
    root.mkdir()
    original = b"\xef\xbb\xbfimport os\n\n\ndef f(h):\n    return os.system('echo ' + h)  # sink\n"
    (root / "app.py").write_bytes(original)
    result = FixEngine().propose(root, make_descriptor("app.py", 5, "os.system"))
    assert isinstance(result, FixProposal)
    target = tmp_path / "apply"
    target.mkdir()
    (target / "app.py").write_bytes(original)
    done = subprocess.run(["git", "apply", "-"], input=result.diff.encode("utf-8"), cwd=str(target),
                          capture_output=True)
    assert done.returncode == 0, done.stderr
    assert (target / "app.py").read_bytes() == result.new_contents["app.py"]
