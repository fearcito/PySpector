"""Runtime sink instrumentation (PLAN section 2): rewrite the planned call in the sandbox copy, ship the
probe runtime, and read back observations.

Modules: ``callsite`` (LibCST rewrite), ``_probe_runtime`` (shipped as ``pyspector_probe.py``),
``prepare`` (writes the probe dir + env), ``events`` (read + bind observations).  Imports are lazy so
that ``import pyspector.verify.instrument`` stays cheap and works without LibCST for event reading.
"""
from __future__ import annotations

__all__ = [
    "InstrumentResult", "prepare_probe", "add_canaries",
    "instrument_source", "instrument_file", "instrument_tree", "InstrumentError",
    "read_events", "observation_for",
]


def __getattr__(name: str):  # PEP 562 lazy exports
    if name in ("InstrumentResult", "prepare_probe", "add_canaries"):
        from pyspector.verify.instrument import prepare
        return getattr(prepare, name)
    if name in ("instrument_source", "instrument_file", "instrument_tree", "InstrumentError"):
        from pyspector.verify.instrument import callsite
        return getattr(callsite, name)
    if name in ("read_events", "observation_for"):
        from pyspector.verify.instrument import events
        return getattr(events, name)
    raise AttributeError(name)
