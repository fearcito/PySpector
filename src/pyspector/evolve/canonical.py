"""Canonical, content-derived recipe identifiers.

A recipe id is ``sha256(canonical_json(recipe without id, maturity, gates, stats, evidence,
quarantine))[:16]`` (hex).  The id therefore depends only on the *semantic* content of a recipe:
applicability, operators/operator + params, preconditions, negative constraints, proof gates, detection
capability/predicates.  The mutable, engine-owned fields (:data:`IGNORED_FIELDS`) never change it.

Invariants:

* ``canonical_id`` is independent of key order and of insignificant whitespace (parsed JSON text gives
  the same id as the dict) and of the order of set-like lists (``operators``, ``preconditions``,
  ``negative_constraints``, ``controls``, ``proof``, ``predicates``) and of duplicate entries in them.
* ``None`` values inside ``applicability`` are dropped (an absent field and an explicit null are the same).
* The same function covers v1/unknown-version recipes: the id is computed over every non-ignored field,
  but such recipes can never execute (see :mod:`pyspector.evolve.schema`).
* :func:`canonical_sha256` over the same bytes is the *staged artifact digest* that peer-review
  attestations are bound to.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Mapping, Union

#: Engine-owned / mutable fields: excluded from the canonical form and therefore from the id.
IGNORED_FIELDS = ("id", "maturity", "gates", "stats", "evidence", "quarantine")

#: Top-level list fields whose order and multiplicity carry no meaning.
SET_LIKE_FIELDS = ("operators", "preconditions", "negative_constraints", "controls", "proof", "predicates")

ID_LENGTH = 16


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _normalise_set_like(values: Any) -> Any:
    if not isinstance(values, list):
        return values
    unique: Dict[str, Any] = {}
    for item in values:
        unique.setdefault(_dumps(item), item)
    return [unique[k] for k in sorted(unique)]


def canonical_form(recipe: Mapping[str, Any]) -> Dict[str, Any]:
    """The recipe stripped of :data:`IGNORED_FIELDS`, with set-like lists sorted and de-duplicated."""
    out: Dict[str, Any] = {}
    for key, value in recipe.items():
        key = str(key)
        if key in IGNORED_FIELDS:
            continue
        if key in SET_LIKE_FIELDS:
            value = _normalise_set_like(value)
        elif key == "applicability" and isinstance(value, Mapping):
            value = {str(k): v for k, v in value.items() if v is not None}
        out[key] = value
    return out


def canonical_json(recipe: Mapping[str, Any]) -> str:
    """Canonical JSON text (sorted keys, compact separators, ASCII-only)."""
    return _dumps(canonical_form(recipe))


def canonical_bytes(recipe: Mapping[str, Any]) -> bytes:
    return canonical_json(recipe).encode("ascii")


def canonical_sha256(recipe: Mapping[str, Any]) -> str:
    """Full hex digest of the canonical bytes: the staged-artifact SHA that attestations bind to."""
    return hashlib.sha256(canonical_bytes(recipe)).hexdigest()


def canonical_id(recipe: Mapping[str, Any]) -> str:
    """The first 16 hex characters of :func:`canonical_sha256`."""
    return canonical_sha256(recipe)[:ID_LENGTH]


def with_id(recipe: Mapping[str, Any]) -> Dict[str, Any]:
    """A shallow copy of ``recipe`` whose ``id`` is the canonical id."""
    out = dict(recipe)
    out["id"] = canonical_id(recipe)
    return out


def has_canonical_id(recipe: Mapping[str, Any]) -> bool:
    return recipe.get("id") == canonical_id(recipe)


def parse_recipe_text(text: Union[str, bytes]) -> Dict[str, Any]:
    """Parse recipe JSON text; raises ``ValueError`` unless the document is a JSON object."""
    value = json.loads(text)
    if not isinstance(value, dict):
        raise ValueError("a recipe must be a JSON object")
    return value


def dump_recipe(recipe: Mapping[str, Any]) -> str:
    """Stable on-disk serialisation (2-space indent, sorted keys, trailing newline)."""
    return json.dumps(recipe, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
