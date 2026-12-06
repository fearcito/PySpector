from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from pyspector.online import state as st

HOLDER = textwrap.dedent("""
    import sys, time
    from pyspector.online.state import InstanceLock
    lock = InstanceLock(sys.argv[1], run_id="child", backend=sys.argv[2] if sys.argv[2] != "default" else None)
    lock.acquire()
    print("ready", flush=True)
    time.sleep(120)
""")

BACKENDS = ["default", "excl"]


def spawn_holder(path: Path, backend: str) -> subprocess.Popen:
    proc = subprocess.Popen([sys.executable, "-c", HOLDER, str(path), backend], stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "ready"
    return proc


def kill(proc: subprocess.Popen) -> None:
    proc.kill()
    proc.wait(10)
    proc.stdout.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_lock_contention_with_real_process(tmp_path, backend):
    path = tmp_path / "online.lock"
    proc = spawn_holder(path, backend)
    try:
        lock = st.InstanceLock(path, backend=None if backend == "default" else backend)
        with pytest.raises(st.LockHeldError) as exc:
            lock.acquire()
        assert exc.value.holder["pid"] == proc.pid
        assert st.lock_is_held(path, backend=None if backend == "default" else backend)
    finally:
        kill(proc)


@pytest.mark.parametrize("backend", BACKENDS)
def test_stale_lock_recovered_after_kill(tmp_path, backend):
    path = tmp_path / "online.lock"
    proc = spawn_holder(path, backend)
    kill(proc)  # kill -9: lock file remains on disk with the dead pid
    assert path.exists()
    b = None if backend == "default" else backend
    assert not st.lock_is_held(path, backend=b)
    with st.InstanceLock(path, run_id="new", backend=b) as lock:
        assert lock.held
        assert json.loads(path.read_text())["pid"] == os.getpid()
    # after release a new acquisition works again
    with st.InstanceLock(path, backend=b):
        pass


def test_excl_stale_by_heartbeat_age(tmp_path):
    path = tmp_path / "online.lock"
    # Holder on another host: pid liveness cannot be checked, only the timestamp.
    path.write_text(json.dumps({"pid": os.getpid(), "host": "other-host", "heartbeat": time.time() - 1000}))
    with st.InstanceLock(path, backend="excl", stale_after=60):
        pass
    path.write_text(json.dumps({"pid": os.getpid(), "host": "other-host", "heartbeat": time.time()}))
    with pytest.raises(st.LockHeldError):
        st.InstanceLock(path, backend="excl", stale_after=60).acquire()


def test_excl_corrupt_lock_is_stale(tmp_path):
    path = tmp_path / "online.lock"
    path.write_text("not json")
    with st.InstanceLock(path, backend="excl"):
        pass


def test_lock_not_reentrant_across_instances_and_heartbeat(tmp_path):
    path = tmp_path / "online.lock"
    a = st.InstanceLock(path).acquire()
    a.heartbeat()
    b = st.InstanceLock(path)
    with pytest.raises(st.LockHeldError):
        b.acquire()
    a.release()
    b.acquire()
    b.release()
    b.release()  # idempotent


def test_unknown_backend_rejected(tmp_path):
    with pytest.raises(ValueError):
        st.InstanceLock(tmp_path / "l", backend="nope")


def test_pid_alive():
    assert st.pid_alive(os.getpid())
    assert not st.pid_alive(0) and not st.pid_alive(-3)
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    assert not st.pid_alive(proc.pid)


def test_atomic_write_json_roundtrip_and_no_tmp_left(tmp_path):
    p = tmp_path / "sub" / "x.json"
    st.atomic_write_json(p, {"b": 1, "a": [1, 2]})
    assert json.loads(p.read_text()) == {"a": [1, 2], "b": 1}
    st.atomic_write_json(p, {"v": 2})
    assert st.read_json(p) == {"v": 2}
    assert [f.name for f in p.parent.iterdir()] == ["x.json"]
    assert st.read_json(tmp_path / "missing.json", "dflt") == "dflt"
    (tmp_path / "bad.json").write_text("{")
    assert st.read_json(tmp_path / "bad.json") is None


def test_atomic_write_failure_leaves_old_file(tmp_path):
    p = tmp_path / "x.json"
    st.atomic_write_json(p, {"ok": 1})

    class Bad:
        def __repr__(self):
            raise RuntimeError("boom")

    with pytest.raises(Exception):
        st.atomic_write_json(p, {"x": Bad()})
    assert st.read_json(p) == {"ok": 1}
    assert [f.name for f in tmp_path.iterdir()] == ["x.json"]


def test_rundir_layout_state_and_config_snapshot(tmp_path):
    rd = st.RunDir(tmp_path / "state", run_id="r1")
    assert rd.queue_path.name == "queue.sqlite" and rd.events_path.name == "events.jsonl"
    assert rd.lock_path.name == "online.lock" and rd.runs_dir.is_dir()
    state = rd.start_run({"limit": 5, "github_token": "ghp_secret", "path": Path("/x"), "tags": {"b", "a"}})
    assert state["status"] == "running" and state["run_id"] == "r1"
    cfg = rd.read_state()["config"]
    assert cfg["github_token"] == "***" and cfg["path"] == "/x" and cfg["tags"] == ["a", "b"] and cfg["limit"] == 5
    assert "ghp_secret" not in rd.state_path.read_text()
    rd2 = st.RunDir(tmp_path / "state", run_id="r2")
    s2 = rd2.start_run({})
    assert s2["resumed"] is True and s2["previous_run_id"] == "r1"
    rd2.finish_run(processed=3)
    assert rd2.read_state()["status"] == "finished" and rd2.read_state()["processed"] == 3


def test_stop_flag(tmp_path):
    rd = st.RunDir(tmp_path)
    assert not rd.stop_requested()
    rd.request_stop("ctrl-c")
    assert rd.stop_requested() and json.loads(rd.stop_path.read_text())["reason"] == "ctrl-c"
    rd.clear_stop()
    rd.clear_stop()
    assert not rd.stop_requested()


def test_run_id_unique_and_sortable():
    ids = {st.new_run_id() for _ in range(50)}
    assert len(ids) == 50 and all(len(i) > 20 for i in ids)


HOSTILE = ["../../etc/passwd", "..", "../x", "a/../../b", "/abs/path", "a\\b/c", "x/..", ".hidden/.git", "o/r\x00evil",
           "owner/", "/", "", "a/b/c/d", "o/‮gpj", "CON/NUL", "a" * 300 + "/" + "b" * 300, "o/r name", "~/x"]


@pytest.mark.parametrize("name", HOSTILE)
def test_repo_dirname_never_escapes(tmp_path, name):
    d = st.repo_dirname(name)
    assert d and "/" not in d and "\\" not in d and "\x00" not in d
    assert d not in (".", "..") and not d.startswith(".")
    assert len(d) < 200
    rd = st.RunDir(tmp_path)
    path = rd.repo_dir(name, create=True)
    assert path.parent == rd.runs_dir and path.is_dir()
    assert os.path.realpath(path).startswith(os.path.realpath(rd.runs_dir))


def test_repo_dirname_benign_and_collision_free():
    assert st.repo_dirname("psf/requests") == "psf__requests"
    assert st.repo_dirname("a-b/c.d_e") == "a-b__c.d_e"
    assert st.repo_dirname("a/b") != st.repo_dirname("a/b ")
    assert st.repo_dirname("a/b c") != st.repo_dirname("a/b_c")
    assert st.repo_dirname("a__b/c") != st.repo_dirname("a/b__c")
    assert st.repo_dirname("../x") != st.repo_dirname(".._/x")


def test_import_without_fcntl(monkeypatch):
    """The module must import and the excl backend must work with no fcntl/msvcrt available."""
    monkeypatch.setitem(sys.modules, "fcntl", None)
    monkeypatch.setitem(sys.modules, "msvcrt", None)
    assert st._backend_default() == "excl"
