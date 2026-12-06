"""Adapter registry and cross-adapter framework detection (ranking, multi-app, negatives)."""
from __future__ import annotations

import shutil
import textwrap
from pathlib import Path
from typing import List, Optional

import pytest

from pyspector.findings.model import (
    EntryContext, FindingDescriptor, Location, SinkInfo, SourceInfo)
from pyspector.verify import adapters
from pyspector.verify.adapters import all_adapters, get_adapter, load_errors
from pyspector.verify.adapters.base import (
    AppModel, Detection, FrameworkAdapter, RouteSpec)
from pyspector.verify.adapters.detect import detect_all, detect_framework, rank_detections

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


def descriptor(file_path: str, framework: Optional[str] = None) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-0", fingerprint="f", rule_id="R", family="command-injection", sink_family="os-system",
        classification="causal", sink=SinkInfo(call="os.system", location=Location(file=file_path, line=3)),
        file_path=file_path, line_number=3, source=SourceInfo(expression="x", kind="http-query"),
        entry=EntryContext(framework=framework))


class FakeAdapter(FrameworkAdapter):
    def __init__(self, name: str, detections: List[Detection]) -> None:
        self.name = name
        self._detections = detections

    def detect(self, project_root: Path) -> Optional[Detection]:
        return self._detections[0] if self._detections else None

    def detect_all(self, project_root: Path) -> List[Detection]:
        return list(self._detections)

    def discover(self, project_root: Path, detection: Detection) -> AppModel:  # pragma: no cover - not used
        raise NotImplementedError

    def resolve_route(self, app, descriptor):  # pragma: no cover
        return None

    def variants(self, app, route, descriptor):  # pragma: no cover
        return []

    def build_request(self, app, route, descriptor, value, variant):  # pragma: no cover
        raise NotImplementedError


def test_registry_discovers_flask_and_skips_helper_modules():
    names = [a.name for a in all_adapters()]
    assert "flask" in names and names == sorted(names)
    assert get_adapter("flask") is get_adapter("FLASK")
    assert get_adapter("nope") is None and get_adapter("") is None
    assert load_errors() == {}
    for helper in ("base", "detect", "common"):
        assert get_adapter(helper) is None


def test_registry_aliases_follow_framework_aliases(monkeypatch):
    fake = FakeAdapter("fastapi", [])
    monkeypatch.setitem(adapters._load(), "fastapi", fake)
    assert get_adapter("starlette") is fake
    assert get_adapter("FastAPI") is fake


def test_registry_survives_a_broken_adapter_module(monkeypatch):
    import importlib
    import pkgutil

    real_iter = pkgutil.iter_modules
    real_import = importlib.import_module

    def fake_iter(path=None, prefix=""):
        yield from real_iter(path, prefix)
        yield pkgutil.ModuleInfo(None, "zz_broken_probe", False)

    def fake_import(name, package=None):
        if name.endswith(".zz_broken_probe"):
            raise RuntimeError("boom")
        return real_import(name, package)

    monkeypatch.setattr(adapters.pkgutil, "iter_modules", fake_iter)
    monkeypatch.setattr(adapters.importlib, "import_module", fake_import)
    try:
        adapters.reload_adapters()
        names = [a.name for a in all_adapters()]
        assert "flask" in names
        assert "RuntimeError: boom" in load_errors()["zz_broken_probe"]
    finally:
        monkeypatch.undo()
        adapters.reload_adapters()
    assert "zz_broken_probe" not in load_errors()
    assert get_adapter("flask") is not None


def test_detect_framework_returns_flask_for_flask_project(tmp_path: Path):
    root = tmp_path / "cmd_basic"
    shutil.copytree(FIXTURES / "cmd_basic", root)
    found = detect_framework(root)
    assert found is not None
    adapter, det = found
    assert adapter.name == "flask" and det.app_dir == "." and det.confidence >= 0.85


def test_detect_framework_none_for_other_frameworks(tmp_path: Path):
    # Frameworks without an adapter (tornado, bottle, ...) are never detected as a supported one.
    (tmp_path / "requirements.txt").write_text("tornado\nbottle\n")
    (tmp_path / "app.py").write_text("import tornado.web\nimport bottle\n")
    assert detect_framework(tmp_path) is None
    assert detect_all(tmp_path) == []


def test_detect_framework_prefers_app_dir_containing_the_finding(tmp_path: Path):
    root = tmp_path / "multi_app"
    shutil.copytree(FIXTURES / "multi_app", root)
    a = detect_framework(root, descriptor("svc_a/app.py"))
    b = detect_framework(root, descriptor("svc_b/app.py"))
    assert a is not None and b is not None
    assert a[1].app_dir == "svc_a" and b[1].app_dir == "svc_b"
    # a scan root prefix in front of the path still matches the directory
    c = detect_framework(root, descriptor("repo/svc_b/app.py"))
    assert c[1].app_dir == "svc_b"
    # without a descriptor the order is deterministic
    assert detect_framework(root)[1].app_dir in ("svc_a", "svc_b")
    assert [d.app_dir for _a, d in detect_all(root)] == [d.app_dir for _a, d in detect_all(root)]


def test_rank_detections_order(tmp_path: Path):
    flask_root = FakeAdapter("flask", [])
    other = FakeAdapter("zeta", [])
    pairs = [
        (flask_root, Detection("flask", 0.9, [], ".")),
        (other, Detection("zeta", 0.95, [], ".")),
        (other, Detection("zeta", 0.5, [], "svc")),
    ]
    # no descriptor: confidence decides
    assert rank_detections(pairs)[0][0] is other and rank_detections(pairs)[0][1].confidence == 0.95
    # finding inside svc/: the deeper app dir wins despite lower confidence
    assert rank_detections(pairs, descriptor("svc/x.py"))[0][1].app_dir == "svc"
    # finding at the root: the framework hint of the descriptor beats confidence
    assert rank_detections(pairs, descriptor("x.py", framework="flask"))[0][0] is flask_root
    # equal everything: adapter name decides
    tie = [(other, Detection("zeta", 0.9, [], ".")), (flask_root, Detection("flask", 0.9, [], "."))]
    assert [a.name for a, _ in rank_detections(tie)] == ["flask", "zeta"]


def test_detect_all_ignores_adapters_that_raise(tmp_path: Path, monkeypatch):
    class Boom(FakeAdapter):
        def detect_all(self, project_root):
            raise RuntimeError("bad adapter")

    good = FakeAdapter("good", [Detection("good", 0.7, ["x"], ".")])
    monkeypatch.setattr("pyspector.verify.adapters.detect.all_adapters", lambda: [Boom("boom", []), good])
    found = detect_framework(tmp_path)
    assert found is not None and found[0] is good


def test_base_detect_all_default_wraps_detect(tmp_path: Path):
    det = Detection("one", 0.5, [], ".")
    assert FakeAdapter.__mro__[1].detect_all(FakeAdapter("one", [det]), tmp_path) == [det]
    assert FrameworkAdapter.detect_all(FakeAdapter("none", []), tmp_path) == []


def test_models_to_dict_are_plain(tmp_path: Path):
    route = RouteSpec(path="/x", methods=["GET"], handler="h", handler_qualname="h")
    assert route.to_dict() == {"path": "/x", "methods": ["GET"], "handler": "h", "handler_qualname": "h",
                               "params": [], "extras": {}}
    det = Detection("flask", 0.5)
    assert det.to_dict()["app_dir"] == "."
