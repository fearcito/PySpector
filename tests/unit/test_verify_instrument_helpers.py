"""Shared helpers for the verify/instrument tests (no tests of its own).

``compare`` runs a program twice - original, and a sandbox copy instrumented with ``prepare_probe`` -
in subprocesses and returns both outcomes plus the probe events, so tests can assert behavioural
equivalence of the rewritten code.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pyspector.verify.instrument.events import read_events
from pyspector.verify.instrument.prepare import InstrumentResult, prepare_probe
from pyspector.verify.models import SinkTarget


def sink_at(src: str, marker: str, call: str, sid: Optional[str] = None, **kw: Any) -> SinkTarget:
    """SinkTarget for the line of ``src`` containing ``marker`` (first occurrence)."""
    for i, line in enumerate(src.split("\n"), 1):
        if marker in line:
            return SinkTarget(sink_id=sid or "s%d" % i, file=kw.pop("file", "m.py"), line=i, call=call, **kw)
    raise AssertionError("marker %r not found" % marker)


def run_python(script: Path, cwd: Path, *, pythonpath: Sequence[Path] = (), env: Optional[Dict[str, str]] = None,
               args: Sequence[str] = (), timeout: float = 60) -> "subprocess.CompletedProcess[str]":
    full = {k: v for k, v in os.environ.items()
            if not k.startswith("PYSPECTOR_") and k not in ("PYTHONPATH", "PYTHONSTARTUP")}
    full["PYTHONDONTWRITEBYTECODE"] = "1"
    full["PYTHONHASHSEED"] = "0"
    full["PYTHONIOENCODING"] = "utf-8"
    if pythonpath:
        full["PYTHONPATH"] = os.pathsep.join(str(p) for p in pythonpath)
    full.update(env or {})
    return subprocess.run([sys.executable, str(script), *args], cwd=str(cwd), env=full, capture_output=True,
                          text=True, timeout=timeout)


@dataclass
class Compared:
    original: "subprocess.CompletedProcess[str]"
    rewritten: "subprocess.CompletedProcess[str]"
    events: List[Dict[str, Any]]
    result: InstrumentResult
    copy_dir: Path
    probe_dir: Path
    out_path: Path
    sinks: List[SinkTarget] = field(default_factory=list)


def compare(tmp_path: Path, files: Dict[str, str], sinks: Sequence[SinkTarget], *, entry: str = "m.py",
            canaries: Sequence[str] = (), py_version: Any = (3, 9), raw: Optional[Dict[str, bytes]] = None) -> Compared:
    orig = tmp_path / "orig"
    orig.mkdir()
    for name, text in files.items():
        p = orig / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="")
    for name, data in (raw or {}).items():
        p = orig / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    copy = tmp_path / "copy"
    shutil.copytree(orig, copy)
    probe = tmp_path / "probe"
    out = tmp_path / "events.jsonl"
    res = prepare_probe(copy, list(sinks), canaries=list(canaries), probe_dir=probe, out_path=str(out),
                        run_id="t1", py_version=py_version)
    o = run_python(orig / entry, orig)
    r = run_python(copy / entry, copy, pythonpath=[probe], env=res.env)
    return Compared(o, r, read_events(out), res, copy, probe, out, list(sinks))
