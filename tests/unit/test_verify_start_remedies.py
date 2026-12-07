"""Start remedies (``pyspector.verify.start_remedies``) for failures seen on real repositories: a directory the app
writes at startup, a dependency that compiles from source, a package-index hiccup; and their engine integration."""
from __future__ import annotations

from pathlib import Path

import pytest

from pyspector.verify.sandbox import image as image_mod
from pyspector.verify.sandbox.base import LaunchSpec, StartError
from pyspector.verify.start_remedies import remedy
from test_verify_depinfer import _FakeSandbox, _engine_and_app, _start

RO = ("  File \"<frozen os>\", line 225, in makedirs\nOSError: [Errno 30] Read-only file system: '/app/blobs'\n"
      "ERROR:    Application startup failed. Exiting.")
EVDEV = "89.70 Failed to build evdev\n89.70 ERROR: Failed to build installable wheels for some pyproject.toml based projects (evdev)"
INDEX = "ERROR: Could not find a version that satisfies the requirement pydantic>=2.12.5 (from versions: none)"


def test_a_directory_written_at_startup_becomes_writable(tmp_path: Path):
    launch = LaunchSpec(command=["python", "app.py"])
    new, kind, note = remedy(launch, RO, root=tmp_path)
    assert kind == "writable-dir" and new.writable_dirs == ["blobs"] and "blobs" in note
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "seed.json").write_text("{}")
    new, kind, _ = remedy(launch, "Read-only file system: '/app/data/app.db'", root=tmp_path)
    assert new.seeded_dirs == ["data"]                                  # holds files: a seeded copy, not a tmpfs
    new, _, _ = remedy(launch, "Read-only file system: '/app/app.db'", root=tmp_path)
    assert new.seeded_dirs == ["."]
    assert remedy(LaunchSpec(command=["x"], writable_dirs=["blobs"]), RO, root=tmp_path) is None   # already tried
    assert remedy(launch, "Read-only file system: '/app/../etc'", root=tmp_path) is None


def test_compilation_failures_install_build_tools_once_from_the_allowlist():
    launch = LaunchSpec(command=["python", "app.py"])
    new, kind, _ = remedy(launch, EVDEV)
    assert kind == "build-tools" and new.system_packages == ["build-essential"]
    new.validate()
    assert remedy(new, EVDEV) is None
    assert remedy(launch, "error: command '/usr/bin/gcc' failed with exit code 1")[1] == "build-tools"
    with pytest.raises(ValueError, match="allowlist"):
        LaunchSpec(command=["x"], system_packages=["curl; rm -rf /"]).validate()


def test_an_index_hiccup_is_retried_once():
    launch = LaunchSpec(command=["python", "app.py"])
    new, kind, _ = remedy(launch, INDEX)
    assert kind == "index-retry" and new == launch and new is not launch
    assert remedy(launch, INDEX, index_retried=True) is None
    assert remedy(launch, "ERROR: No matching distribution found for nonexistent-pkg==9") is None


def test_the_dockerfile_installs_allowlisted_system_packages_before_the_dependencies():
    launch = LaunchSpec(command=["python", "app.py"], requirements_files=["requirements.txt"],
                        system_packages=["build-essential"])
    lines = image_mod.render_dockerfile(launch, "python:3.12-slim").splitlines()
    apt = next(i for i, l in enumerate(lines) if "apt-get install" in l)
    pip = next(i for i, l in enumerate(lines) if '"pip", "install", "-r"' in l)
    assert apt < pip and "build-essential" in lines[apt]
    assert "apt-get" not in image_mod.render_dockerfile(LaunchSpec(command=["x"]), "python:3.12-slim")


def test_the_engine_applies_remedies_one_after_another(tmp_path: Path):
    engine, app, inst = _engine_and_app(tmp_path)
    sandbox = _FakeSandbox([StartError("dependency-install-failed", INDEX),
                            StartError("dependency-install-failed", EVDEV),
                            StartError("start-failed", RO), "ok"])
    _prepared, running = _start(engine, sandbox, app, inst, tmp_path)
    assert len(sandbox.launches) == 4
    final = sandbox.launches[-1]
    assert final.system_packages == ["build-essential"] and final.writable_dirs == ["blobs"]
    assert app.launch is final and running.launch is final
    assert any(n.startswith("deps: the package index") for n in app.notes)
    assert any(n.startswith("start: the app writes blobs") for n in app.notes)
