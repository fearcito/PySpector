"""End to end: plaintext-password family verifier through ``VerificationEngine`` + ``LocalSandbox`` on
Flask fixture apps.  Vulnerable registrations store the plaintext (SQLite file and in-memory store read
back through the app's own dump route); hashed variants and false-verification negatives (echoed in the
response, kept in an unrelated column, secret-gated) never verify."""
from __future__ import annotations

import ast
import shutil
import sys
from pathlib import Path
from typing import List, Optional

import pytest

pytest.importorskip("flask")

from pyspector.findings.model import (  # noqa: E402
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo,
)
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"

PW = dict(rule_id="PLAIN_PWD001", family="plaintext-password", sink_family="orm-create", verifier="password",
         request_encoding="form")


def make_descriptor(root: Path, marker: str, *, call: str, route: str, arg_keyword: Optional[str] = "password",
                    methods=("POST",), fid: str = "1", rel: str = "app.py") -> FindingDescriptor:
    src = (root / rel).read_text(encoding="utf-8")
    line = next(i for i, text in enumerate(src.split("\n"), 1) if marker in text)
    best = None
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno <= line <= node.end_lineno \
                and ast.unparse(node.func).replace(" ", "") == call.replace(" ", ""):
            if best is None or node.lineno >= best.lineno:
                best = node
    assert best is not None, "call %s not found at line %d" % (call, line)
    if arg_keyword:
        arg_node = next(k.value for k in best.keywords if k.arg == arg_keyword)
        arg = ArgumentInfo(keyword=arg_keyword, expression=ast.get_source_segment(src, arg_node) or "")
    else:
        arg_node = best.func.value
        arg = ArgumentInfo(expression=ast.get_source_segment(src, arg_node) or "", receiver=True)
    return FindingDescriptor(
        finding_id="pys1-" + fid.rjust(16, "0"), fingerprint="f" * 40, classification="causal",
        sink=SinkInfo(call=call, location=Location(file=rel, line=best.lineno, col=best.col_offset,
                                                   end_line=best.end_lineno, end_col=best.end_col_offset),
                      argument=arg),
        file_path=rel, line_number=best.lineno, code=src.split("\n")[best.lineno - 1].strip(), flow_shape="direct",
        source=SourceInfo(expression="request.form['password']", kind="http-form", name="password"),
        required_inputs=[InputSpec(name="password", location="form", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=list(methods), handler="h")),
        **PW)


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    work = tmp_path / "work"
    work.mkdir()

    class Space:
        def copy(self, name: str) -> Path:
            dest = tmp_path / ("app_" + name)
            shutil.copytree(FIXTURES / name, dest)
            return dest

        def verify(self, root: Path, descriptors: List[FindingDescriptor], attempts: int = 3):
            options = VerifyOptions(runtime="local", install_deps=False, python=sys.executable, oracle_wait_s=0.6,
                                    max_attempts=attempts, work_root=str(work),
                                    limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
            return VerificationEngine(root, options).verify(descriptors)

    return Space()


def assert_verified(result):
    assert result.outcome == "verified", result.reason
    assert result.is_verified() and not result.proof_errors()
    assert result.oracle.kind == "stored-value"
    assert result.sink_observation.matched_planned_sink and result.sink_observation.carries_canary
    assert any(c.kind == "negative" and c.passed and not c.effect_observed for c in result.controls)
    assert any(c.kind == "legitimate" and c.passed for c in result.controls)


def test_plaintext_create_into_sqlite_is_verified(workspace):
    root = workspace.copy("password_plain_sqlite")
    d = make_descriptor(root, "SINK-CREATE", call="User.objects.create", route="/register", fid="1")
    r = workspace.verify(root, [d])[d.finding_id]
    assert_verified(r)
    assert "accounts.db" in r.oracle.data["hits"][0]


def test_plaintext_save_into_memory_store_is_verified_through_readback(workspace):
    root = workspace.copy("password_plain_memory")
    d = make_descriptor(root, "SINK-SAVE", call="account.save", route="/signup", arg_keyword=None, fid="2")
    r = workspace.verify(root, [d])[d.finding_id]
    assert_verified(r)
    assert "/admin/users" in r.oracle.data["hits"][0]


def test_werkzeug_hashed_password_is_not_verified(workspace):
    root = workspace.copy("password_safe_hashed")
    d = make_descriptor(root, "SINK-HASHED", call="User.objects.create", route="/register", fid="3")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()


def test_pbkdf2_hashed_password_is_not_verified(workspace):
    root = workspace.copy("password_safe_pbkdf2")
    d = make_descriptor(root, "SINK-SAVE-HASHED", call="account.save", route="/signup", arg_keyword=None, fid="4")
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome == "not-reproduced" and not r.is_verified()


@pytest.mark.parametrize("marker,route,fid", [
    ("SINK-ECHO", "/echo", "5"),      # hashed before storing; only the HTTP response echoes the plaintext
    ("SINK-NOTE", "/note", "6"),      # hashed before storing; plaintext kept in an unrelated 'note' column
    ("SINK-SECRET", "/secret", "7"),  # the plaintext create() only runs behind a secret admin token
])
def test_false_verification_negatives(workspace, marker, route, fid):
    root = workspace.copy("password_false_positives")
    d = make_descriptor(root, marker, call="User.objects.create", route=route, fid=fid)
    r = workspace.verify(root, [d])[d.finding_id]
    assert r.outcome != "verified" and not r.is_verified()
