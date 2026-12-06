"""Tests for the plaintext-password family verifier: static store/read-route discovery, SQLite password
scanning, response text matching, request shaping (identity/confirm siblings) and the ``stored-value``
oracle (``evaluate``/``precheck``), including false-verification negatives."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, InputSpec, Location, SinkInfo, SourceInfo
from pyspector.verify.adapters.base import AppModel, DbInfo, RouteSpec
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.password import (
    PasswordVerifier,
    discover_db_files,
    discover_readback_paths,
    password_in_text,
    shape_identity,
    sqlite_password_hits,
)
from pyspector.verify.models import OracleSpec, ProbeObservation, RequestSpec
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp


def descriptor(call="User.objects.create", keyword="password", line=4,
               code="User.objects.create(password=pw)") -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "d" * 16, fingerprint="f" * 40, rule_id="PLAIN_PWD001",
        family="plaintext-password", sink_family="orm-create", classification="causal", verifier="password",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(keyword=keyword, expression="pw")),
        file_path="app.py", line_number=line, code=code, flow_shape="direct", request_encoding="form",
        source=SourceInfo(expression="request.form['password']", kind="http-form", name="password"),
    )


# --------------------------------------------------------------------------------------------
# sqlite scanning
# --------------------------------------------------------------------------------------------

def make_db(path: Path, rows, column="password", extra_cols=()):
    conn = sqlite3.connect(str(path))
    cols = "id INTEGER PRIMARY KEY, username TEXT, %s TEXT" % column
    for c in extra_cols:
        cols += ", %s TEXT" % c
    conn.execute("CREATE TABLE users (%s)" % cols)
    for row in rows:
        placeholders = ", ".join(["?"] * len(row))
        names = ", ".join(["username", column] + list(extra_cols))
        conn.execute("INSERT INTO users (%s) VALUES (%s)" % (names, placeholders), row)
    conn.commit()
    conn.close()


def test_sqlite_password_hits_finds_plaintext(tmp_path):
    db = tmp_path / "a.db"
    make_db(db, [("alice", "pysexploittoken000")])
    hits, errors = sqlite_password_hits({"a.db": {"": db.read_bytes()}}, "pysexploittoken000")
    assert hits == ["a.db:users.password"] and not errors


def test_sqlite_password_hits_misses_hashed_value():
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "a.db"
        make_db(db, [("alice", "sha256$deadbeef")])
        hits, _ = sqlite_password_hits({"a.db": {"": db.read_bytes()}}, "pysexploittoken000")
        assert hits == []


def test_sqlite_password_hits_ignores_non_password_column():
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "a.db"
        make_db(db, [("alice", "hashed", "pysexploittoken000")], extra_cols=("note",))
        hits, _ = sqlite_password_hits({"a.db": {"": db.read_bytes()}}, "pysexploittoken000")
        assert hits == []                 # only in 'note', not a password-like column


def test_sqlite_password_hits_reports_errors_on_corrupt_file():
    hits, errors = sqlite_password_hits({"bad.db": {"": b"not a sqlite file"}}, "x")
    assert hits == [] and errors


# --------------------------------------------------------------------------------------------
# response text matching
# --------------------------------------------------------------------------------------------

def test_password_in_text_json():
    assert password_in_text(json.dumps({"username": "a", "password": "pysexploittoken000"}), "pysexploittoken000")
    assert not password_in_text(json.dumps({"username": "pysexploittoken000"}), "pysexploittoken000")
    assert not password_in_text(json.dumps({"note": "pysexploittoken000"}), "pysexploittoken000")


def test_password_in_text_nested_json():
    body = json.dumps({"users": [{"id": 1, "credential": "pysexploittoken000"}]})
    assert password_in_text(body, "pysexploittoken000")


def test_password_in_text_plain_label():
    assert password_in_text("username: alice, password: pysexploittoken000", "pysexploittoken000")
    assert not password_in_text("note: pysexploittoken000", "pysexploittoken000")


def test_password_in_text_token_as_substring_of_longer_value_is_not_a_match():
    assert not password_in_text("password: pysexploittoken000extra", "pysexploittoken000")


# --------------------------------------------------------------------------------------------
# static discovery
# --------------------------------------------------------------------------------------------

def app_model(databases=(), routes=()) -> AppModel:
    from pyspector.verify.sandbox.base import LaunchSpec

    return AppModel(framework="flask", project_root=".", app_dir=".", routes=list(routes),
                    launch=LaunchSpec(command=["python", "app.py"]), databases=list(databases))


def make_ctx(d, app, route, project_root=None, limit=8) -> PlanContext:
    class FakeAdapter:
        def variants(self, app, route, descr):
            return ["form"]

        def build_request(self, app, route, descr, value, variant):
            return RequestSpec(method="POST", path=route.path, form={"password": [value], "username": ["u"]},
                               encoding="form")

    return PlanContext(descriptor=d, app=app, route=route, adapter=FakeAdapter(), canary_factory=CanaryFactory(seed=9),
                       canary_dir="/canary", oracle_url="http://oracle", recipe=RequestRecipe(), limit=limit,
                       project_root=project_root)


def test_discover_db_files_from_app_model_and_source(tmp_path):
    (tmp_path / "app.py").write_text("DB_PATH = 'accounts.db'\n")
    app = app_model(databases=[DbInfo(kind="sqlite", detail="other.db")])
    ctx = make_ctx(descriptor(), app, RouteSpec(path="/register", methods=["POST"], handler="h", handler_qualname="h"),
                   project_root=tmp_path)
    files = discover_db_files(ctx)
    assert "other.db" in files and "accounts.db" in files


def test_discover_db_files_ignores_memory_and_env_markers():
    app = app_model(databases=[DbInfo(kind="sqlite", detail="memory"), DbInfo(kind="sqlite", detail="env:DB_URL")])
    ctx = make_ctx(descriptor(), app, RouteSpec(path="/register", methods=["POST"], handler="h", handler_qualname="h"))
    assert discover_db_files(ctx) == []


def test_discover_readback_paths_prefers_hinted_routes():
    sink_route = RouteSpec(path="/signup", methods=["POST"], handler="h", handler_qualname="h")
    routes = [
        sink_route,
        RouteSpec(path="/health", methods=["GET"], handler="health", handler_qualname="health"),
        RouteSpec(path="/admin/users", methods=["GET"], handler="dump", handler_qualname="dump"),
        RouteSpec(path="/other", methods=["GET"], handler="o", handler_qualname="o",
                  params=[InputSpec(name="id", location="query", role="other", required=True)]),
    ]
    app = app_model(routes=routes)
    ctx = make_ctx(descriptor(), app, sink_route)
    assert discover_readback_paths(ctx) == ["/admin/users"]


def test_shape_identity_sets_siblings_without_touching_tainted_field():
    req = RequestSpec(method="POST", path="/signup", form={"password": ["TOKEN"], "username": ["old"],
                                                            "confirm_password": ["old"]}, encoding="form")
    out = shape_identity(req, "password", "benignpw", "newid")
    assert out.form["password"] == ["TOKEN"]              # tainted field untouched
    assert out.form["username"] == ["unewid"]
    assert out.form["confirm_password"] == ["benignpw"]


# --------------------------------------------------------------------------------------------
# plans
# --------------------------------------------------------------------------------------------

def test_build_plans_refuses_hashing_by_design():
    d = descriptor(call="User.objects.create_user")
    app = app_model(databases=[DbInfo(kind="sqlite", detail="x.db")])
    ctx = make_ctx(d, app, RouteSpec(path="/signup", methods=["POST"], handler="h", handler_qualname="h"))
    assert PasswordVerifier().build_plans(ctx) == []
    assert any("hashes the password by design" in n for n in ctx.notes)


def test_build_plans_refuses_without_any_store():
    app = app_model()
    ctx = make_ctx(descriptor(), app, RouteSpec(path="/signup", methods=["POST"], handler="h", handler_qualname="h"))
    assert PasswordVerifier().build_plans(ctx) == []
    assert any("no readable credential store" in n for n in ctx.notes)


def test_build_plans_records_tokens_and_stores():
    app = app_model(databases=[DbInfo(kind="sqlite", detail="x.db")])
    ctx = make_ctx(descriptor(), app, RouteSpec(path="/signup", methods=["POST"], handler="h", handler_qualname="h"))
    plans = PasswordVerifier().build_plans(ctx)
    assert len(plans) == 1
    plan = plans[0]
    assert plan.oracle.kind == "stored-value" and plan.verifier == "password"
    assert len(set(plan.oracle.params["tokens"])) == len(plan.oracle.params["tokens"])
    assert [c.name for c in plan.controls] == ["negative", "legitimate"]
    assert plan.oracle.params["db_files"] == ["x.db"]


# --------------------------------------------------------------------------------------------
# evaluate() / precheck()
# --------------------------------------------------------------------------------------------

class FakeRun(RunningApp):
    def __init__(self, files: Optional[Dict[str, bytes]] = None, routes: Optional[Dict[str, str]] = None):
        self.files = dict(files or {})
        self.routes = dict(routes or {})

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def request(self, spec):
        body = self.routes.get(spec.path)
        if body is None:
            return HttpResult(status=404)
        return HttpResult(status=200, body=body.encode())

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return path in self.files

    def read_file(self, path):
        return self.files.get(path)

    def oracle_hits(self, token=None):
        return []

    def oracle_put(self, name, value):
        pass

    def oracle_get(self, name):
        return None

    def oracle_clear(self):
        pass

    def is_running(self):
        return True

    def stop(self):
        pass


def plan_for(token, db_files=(), readback_paths=()):
    from pyspector.verify.models import ExploitPlan, SinkTarget

    return ExploitPlan(
        plan_id="p", finding_id="f", family="plaintext-password", verifier="password", framework="fake",
        sink=SinkTarget(sink_id="f", file="app.py", line=4, call="User.objects.create"),
        request=RequestSpec(method="POST", path="/signup", form={"password": [token]}, encoding="form"),
        oracle=OracleSpec(kind="stored-value", params={"tokens": [token], "canary_dir": "/canary",
                                                       "db_files": list(db_files), "readback_paths": list(readback_paths)}),
    )


OBS_OK = ProbeObservation(sink_id="f", file="app.py", line=4, call="User.objects.create",
                          matched_planned_sink=True, carries_canary=True)
OBS_NO_CANARY = ProbeObservation(sink_id="f", file="app.py", line=4, call="User.objects.create",
                                 matched_planned_sink=True, carries_canary=False)


def eval_ctx(plan, run, obs=OBS_OK):
    return EvalContext(plan=plan, responses=[HttpResult(status=201)], run=run, observation=obs)


def test_evaluate_finds_plaintext_in_sqlite(tmp_path):
    db = tmp_path / "x.db"
    make_db(db, [("alice", "pysexploittoken000")])
    plan = plan_for("pysexploittoken000", db_files=["x.db"])
    run = FakeRun(files={"x.db": db.read_bytes()})
    out = PasswordVerifier().evaluate(eval_ctx(plan, run))
    assert out.effect_observed and "x.db:users.password" in out.evidence.data["hits"]


def test_evaluate_hashed_password_is_not_effect(tmp_path):
    db = tmp_path / "x.db"
    make_db(db, [("alice", "sha256$deadbeef")])
    plan = plan_for("pysexploittoken000", db_files=["x.db"])
    run = FakeRun(files={"x.db": db.read_bytes()})
    out = PasswordVerifier().evaluate(eval_ctx(plan, run))
    assert not out.effect_observed


def test_evaluate_requires_planned_sink_binding(tmp_path):
    db = tmp_path / "x.db"
    make_db(db, [("alice", "pysexploittoken000")])
    plan = plan_for("pysexploittoken000", db_files=["x.db"])
    run = FakeRun(files={"x.db": db.read_bytes()})
    out = PasswordVerifier().evaluate(eval_ctx(plan, run, obs=OBS_NO_CANARY))
    assert not out.effect_observed and "did not carry" in out.evidence.detail


def test_evaluate_readback_route_json():
    plan = plan_for("pysexploittoken000", readback_paths=["/admin/users"])
    run = FakeRun(routes={"/admin/users": json.dumps([{"username": "a", "password": "pysexploittoken000"}])})
    out = PasswordVerifier().evaluate(eval_ctx(plan, run))
    assert out.effect_observed


def test_evaluate_no_store_reachable_is_not_effect():
    plan = plan_for("pysexploittoken000", db_files=["missing.db"])
    out = PasswordVerifier().evaluate(eval_ctx(plan, FakeRun()))
    assert not out.effect_observed


def test_precheck_refuses_stale_stored_token(tmp_path):
    db = tmp_path / "x.db"
    make_db(db, [("alice", "pysexploittoken000")])
    plan = plan_for("pysexploittoken000", db_files=["x.db"])
    ctx = EvalContext(plan=plan, responses=[], run=FakeRun(files={"x.db": db.read_bytes()}))
    reason = PasswordVerifier().precheck(ctx)
    assert reason is not None and "already stored" in reason


def test_precheck_passes_for_fresh_token(tmp_path):
    db = tmp_path / "x.db"
    make_db(db, [("alice", "somethingelse")])
    plan = plan_for("pysexploittoken000", db_files=["x.db"])
    ctx = EvalContext(plan=plan, responses=[], run=FakeRun(files={"x.db": db.read_bytes()}))
    assert PasswordVerifier().precheck(ctx) is None


def test_password_verifier_is_auto_discovered():
    families_base.reset_registry()
    try:
        verifier = families_base.get_verifier("password")
        assert isinstance(verifier, PasswordVerifier)
        assert "password" not in families_base.registry_errors()
        assert verifier.families == ("plaintext-password",) and verifier.oracle_kinds == ("stored-value",)
    finally:
        families_base.reset_registry()
