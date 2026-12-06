"""Family verifiers: one module per vulnerability family (auto-discovered, see ``families.base``).

Importing this package has no side effects; the registry is built on first use of
:func:`registry` / :func:`verifier_for`.
"""
from __future__ import annotations

from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    all_verifiers,
    get_verifier,
    registry,
    registry_errors,
    reset_registry,
    verifier_for,
)

__all__ = [
    "EvalContext", "EvalOutcome", "FamilyVerifier", "PlanContext", "all_verifiers", "get_verifier",
    "registry", "registry_errors", "reset_registry", "verifier_for",
]
