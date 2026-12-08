from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from pyspector.online import preflight as pf
from pyspector.online.state import InstanceLock


class FakeProbes(pf.Probes):
    def __init__(self, **kw):
        self.cfg = {"git": "git version 2.40", "docker": "27.0.1", "images": {"python:3.11-slim"}, "pull": True,
                    "disk": 100.0, "cpus": 8.0, "mem": 32.0, "missing_modules": set(), "network": True,
                    "locked": False, "env": {"GITHUB_TOKEN": "ghp_secretvalue"}}
        self.cfg.update(kw)
        self.calls = []

    def git_version(self): return self.cfg["git"]
    def docker_version(self): return self.cfg["docker"]
    def docker_image_present(self, image): return image in self.cfg["images"]
    def docker_can_pull(self, image):
        self.calls.append(("pull", image))
        return self.cfg["pull"]
    def disk_free_gib(self, path): return self.cfg["disk"]
    def cpu_mem(self): return {"cpus": self.cfg["cpus"], "memory_gib": self.cfg["mem"]}
    def can_import(self, module): return "ImportError: no" if module in self.cfg["missing_modules"] else None
    def network_reachable(self, host): return self.cfg["network"]
    def lock_held(self, path): return self.cfg["locked"]
    def env(self): return self.cfg["env"]


def run(tmp_path, probes=None, **opts):
    opts.setdefault("state_dir", str(tmp_path / "state"))
    opts.setdefault("images", ("python:3.11-slim",))
    return pf.run_preflight(opts, probes or FakeProbes())


def by_name(report):
    return {c.name: c for c in report.checks}


def test_all_ok(tmp_path):
    rep = run(tmp_path)
    assert rep.ok and not rep.failures
    names = by_name(rep)
    assert {"git", "docker", "docker-images", "state-dir", "disk", "resources", "python:libcst", "python:jsonschema",
            "rust-extension", "github-token", "network", "playwright", "lock"} <= set(names)
    assert names["github-token"].status == "ok"
    assert all(c.status == "ok" for c in rep.checks)


def test_token_value_never_in_output(tmp_path):
    rep = run(tmp_path)
    assert "ghp_secretvalue" not in rep.render() and "ghp_secretvalue" not in rep.to_json()


def test_no_token_warns(tmp_path):
    rep = run(tmp_path, FakeProbes(env={}))
    c = by_name(rep)["github-token"]
    assert rep.ok and c.status == "warn" and "60" in c.detail


def test_docker_down_fails_when_verifying_warns_otherwise(tmp_path):
    rep = run(tmp_path, FakeProbes(docker=None))
    assert not rep.ok and by_name(rep)["docker"].status == "fail" and "docker-images" not in by_name(rep)
    rep2 = run(tmp_path, FakeProbes(docker=None), verify=False, local_only=True)
    assert rep2.ok and by_name(rep2)["docker"].status == "warn"


def test_missing_image_pull_paths(tmp_path):
    rep = run(tmp_path, FakeProbes(images=set()))
    assert by_name(rep)["docker-images"].status == "ok" and "pulled on first use" in by_name(rep)["docker-images"].detail
    rep = run(tmp_path, FakeProbes(images=set(), pull=False))
    assert by_name(rep)["docker-images"].status == "warn"
    p = FakeProbes(images=set(), network=False)
    rep = run(tmp_path, p)
    assert by_name(rep)["docker-images"].status == "fail" and not p.calls  # offline: do not even try pulling
    assert by_name(rep)["network"].status == "fail"
    rep = run(tmp_path, FakeProbes(network=False), local_only=True)
    assert by_name(rep)["network"].status == "warn" and rep.ok


def test_disk_and_resources(tmp_path):
    assert by_name(run(tmp_path, FakeProbes(disk=1.0)))["disk"].status == "fail"
    assert by_name(run(tmp_path, FakeProbes(disk=None)))["disk"].status == "warn"
    assert by_name(run(tmp_path, FakeProbes(disk=2.0), min_free_gb=1))["disk"].status == "ok"
    assert by_name(run(tmp_path, FakeProbes(mem=1.5)))["resources"].status == "fail"
    assert by_name(run(tmp_path, FakeProbes(mem=8.0), concurrency=8, docker_memory="2g"))["resources"].status == "warn"
    assert by_name(run(tmp_path, docker_memory="lots"))["resources"].status == "fail"


def test_missing_python_deps_fail_playwright_warns(tmp_path):
    rep = run(tmp_path, FakeProbes(missing_modules={"libcst", "pyspector._rust_core", "playwright.sync_api"}),
              verify=False)
    n = by_name(rep)
    assert n["python:libcst"].status == "fail" and n["rust-extension"].status == "fail"
    assert n["python:jsonschema"].status == "ok" and n["playwright"].status == "warn"
    assert "pip install libcst" in n["python:libcst"].fix_hint
    # with the Docker runtime the browser oracle runs in a container: no host playwright is needed
    docker = by_name(run(tmp_path, FakeProbes(missing_modules={"playwright.sync_api"}), verify=True))
    assert docker["playwright"].status == "ok" and "container" in docker["playwright"].detail


def test_git_missing_and_lock_held(tmp_path):
    rep = run(tmp_path, FakeProbes(git=None, locked=True))
    n = by_name(rep)
    assert n["git"].status == "fail" and n["lock"].status == "fail" and not rep.ok
    assert by_name(run(tmp_path, FakeProbes(locked=True), check_lock=False)).get("lock") is None


def test_state_dir_not_writable(tmp_path):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        if os.access(str(ro), os.W_OK):
            pytest.skip("running as a user that ignores permissions")
        rep = run(tmp_path, state_dir=str(ro / "state"))
        assert by_name(rep)["state-dir"].status == "fail"
    finally:
        ro.chmod(0o700)


def test_rendering_and_json(tmp_path):
    rep = run(tmp_path, FakeProbes(docker=None, env={}))
    text = rep.render()
    assert "[FAIL] docker" in text and "[warn] github-token" in text and "fix:" in text and "NOT READY" in text
    data = json.loads(rep.to_json())
    assert data["ok"] is False and all({"name", "status", "detail", "fix_hint"} <= set(c) for c in data["checks"])
    assert "READY" in run(tmp_path).render().splitlines()[-1] and "NOT" not in run(tmp_path).render().splitlines()[-1]


def test_real_lock_probe(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    with InstanceLock(state / "online.lock"):
        rep = pf.run_preflight({"state_dir": str(state), "check_network": False}, _Real())
        assert by_name(rep)["lock"].status == "fail"
    rep = pf.run_preflight({"state_dir": str(state), "check_network": False}, _Real())
    assert by_name(rep)["lock"].status == "ok"


class _Real(FakeProbes):
    def lock_held(self, path):
        return pf.Probes.lock_held(self, path)


def test_default_probes_are_deterministic_offline_safe(tmp_path):
    """The default Probes object's cheap local probes work without Docker/network (no assertions on host state)."""
    p = pf.Probes()
    assert p.can_import("json") is None and "Error" in (p.can_import("definitely_not_a_module_xyz") or "")
    assert p.disk_free_gib(str(tmp_path)) > 0 and p.cpu_mem()["cpus"] >= 1
    assert p.which("definitely-not-a-binary-xyz") is None
