"""Driveable findings: stable identity, rule catalog and enrichment (see ``docs/online``).

Submodules are imported lazily by their users; this package intentionally re-exports only the data
model so that importing ``pyspector.findings`` stays cheap and cycle-free.
"""
from __future__ import annotations

from pyspector.findings.model import SCHEMA_VERSION, FindingDescriptor

__all__ = ["SCHEMA_VERSION", "FindingDescriptor"]
