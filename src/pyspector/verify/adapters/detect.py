"""Framework detection across all registered adapters.

:func:`detect_framework` asks every adapter for its detections (one per application directory of a
multi-app repository) and returns the best ``(adapter, detection)``.

Ranking (most important first)
-------------------------------
1. *Application-directory specificity*: when a descriptor is given, a detection whose ``app_dir``
   contains the finding's file wins, deeper ``app_dir`` first (a nested service beats the repo root).
2. A ``descriptor.entry.framework`` hint that names the adapter.
3. Detection confidence.
4. Adapter name (deterministic tie-break).

Invariants: static only (adapters never execute repository code); an adapter that raises is skipped,
never propagated; no detection yields ``None``.

Python 3.9 compatible.
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.adapters import all_adapters
from pyspector.verify.adapters.base import Detection, FrameworkAdapter
from pyspector.verify.adapters.common import under_dir


def _descriptor_file(descriptor: Optional[FindingDescriptor]) -> Optional[str]:
    if descriptor is None:
        return None
    return descriptor.file_path or (descriptor.sink.location.file if descriptor.sink else None) or None


def _contains(app_dir: str, file_path: Optional[str]) -> bool:
    """Is ``file_path`` inside ``app_dir``?  Tolerates a scan-root prefix on ``file_path``."""
    if not file_path:
        return False
    if app_dir in ("", "."):
        return True
    norm = file_path.replace("\\", "/")
    d = app_dir.strip("/")
    return under_dir(norm, d) or ("/" + d + "/") in ("/" + norm)


def rank_detections(pairs: List[Tuple[FrameworkAdapter, Detection]],
                    descriptor: Optional[FindingDescriptor] = None) -> List[Tuple[FrameworkAdapter, Detection]]:
    """``pairs`` ordered best first (see module docstring)."""
    file_path = _descriptor_file(descriptor)
    hint = descriptor.normalized_framework if descriptor is not None else None

    def key(pair: Tuple[FrameworkAdapter, Detection]) -> Tuple[int, int, float, str]:
        adapter, det = pair
        depth = -1
        if file_path and _contains(det.app_dir, file_path):
            depth = 0 if det.app_dir in ("", ".") else len(det.app_dir.strip("/").split("/"))
        return (-depth, 0 if hint and adapter.name == hint else 1, -det.confidence, adapter.name)

    return sorted(pairs, key=key)


def detect_all(project_root: Path, descriptor: Optional[FindingDescriptor] = None
               ) -> List[Tuple[FrameworkAdapter, Detection]]:
    """Every detection of every adapter, best first."""
    pairs: List[Tuple[FrameworkAdapter, Detection]] = []
    for adapter in all_adapters():
        try:
            detections = adapter.detect_all(Path(project_root))
        except Exception:  # noqa: BLE001 - a misbehaving adapter must not break detection
            continue
        for det in detections:
            pairs.append((adapter, det))
    return rank_detections(pairs, descriptor)


def detect_framework(project_root: Path, descriptor: Optional[FindingDescriptor] = None
                     ) -> Optional[Tuple[FrameworkAdapter, Detection]]:
    """The best ``(adapter, detection)`` for the project (and finding), or ``None``."""
    ranked = detect_all(project_root, descriptor)
    return ranked[0] if ranked else None
