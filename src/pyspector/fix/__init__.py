"""Typed deterministic fixes (PLAN section 3).

Modules
    ``models``      FixResult / ProofStep and the six-step proof sandwich vocabulary
    ``registry``    allowlisted operator registry (auto-discovers ``fix/operators/*``)
    ``operators``   one module per operator family (``base.FixOperator``; ``shell_free``...)
    ``cstutil``     LibCST helpers (spans, string-build decomposition, imports, format-preserving edits)
    ``contract``    behavioural-contract inference (shell skeleton -> argv words)
    ``engine``      ``FixEngine.propose`` -> ``FixProposal`` | ``NoSafeFix``
    ``diffing``     whole, stable unified diffs
    ``treecopy``    copy/restore project trees for the proof
    ``tests_runner``detect and run the project's own tests
    ``proof``       ``prove_fix``: the proof sandwich -> ``FixResult``

Importing this package is cheap (no LibCST); the convenience names below load lazily.
"""
from __future__ import annotations

from typing import Any

_LAZY = {
    "FixEngine": "pyspector.fix.engine",
    "FixProposal": "pyspector.fix.engine",
    "FixCandidate": "pyspector.fix.engine",
    "propose_fix": "pyspector.fix.engine",
    "prove_fix": "pyspector.fix.proof",
    "ExploitRunner": "pyspector.fix.proof",
    "ReplayOutcome": "pyspector.fix.proof",
    "NoSafeFix": "pyspector.fix.operators.base",
    "FixOperator": "pyspector.fix.operators.base",
    "TestsRunner": "pyspector.fix.tests_runner",
    "TestOutcome": "pyspector.fix.tests_runner",
}

__all__ = sorted(_LAZY)


def __getattr__(name: str) -> Any:
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError("module 'pyspector.fix' has no attribute %r" % name)
    import importlib

    return getattr(importlib.import_module(module), name)
