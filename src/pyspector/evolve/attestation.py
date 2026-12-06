"""Promotion attestations: SHA-bound, tool-issued, optionally HMAC-signed.

An attestation is the machine-checkable record that a deterministic peer review
(:mod:`pyspector.evolve.peer_review`) approved *exactly* one staged recipe set.  It is the only thing
that lets :mod:`pyspector.evolve.promote` write recipes into the corpus and
:mod:`pyspector.evolve.gitpush` commit them.

Shape (``attestation-v1`` JSON Schema in ``pyspector/schemas``)::

    {schema_version: 1, policy, kind: promotion|demotion,
     artifact_sha256, recipes: [{id, kind, sha256, positive_fixtures?, negative_fixtures?}],
     reviewer: {kind: "tool", tool, version}, checks: [{name, passed, detail}],
     decision: approve|reject, created_at, base_manifest_sha256, signature?: {alg, value}}

Invariants

* ``artifact_sha256`` is :func:`artifact_digest`: SHA-256 over the canonical bytes
  (:func:`pyspector.evolve.canonical.canonical_json`) of the staged recipes sorted by ``(id, kind)``.
  The canonical form excludes the engine-owned fields (maturity, gates, stats, evidence), so
  re-evaluation never invalidates an attestation but any change of *semantic* content does.
* The reviewer is a tool (name + version); no person identity is ever recorded.
* Signing key: ``PYSPECTOR_ATTEST_KEY`` (the secret itself) or ``PYSPECTOR_ATTEST_KEY_FILE`` (path
  of a file holding it); the key is never stored in the repository, never logged and never echoed.
  When a key is configured :func:`verify_attestation` REQUIRES a valid signature (an unsigned or
  forged attestation fails); ``require_signature=True`` without a key also fails (fail closed).
* Verification fails for: schema violations, wrong policy/kind, ``decision != approve``, any failed
  or missing mandatory check, a recipe set that differs in any recipe (tampered recipe, extra or
  missing recipe), a wrong artifact SHA, a stale ``base_manifest_sha256`` (when the caller supplies
  the current one), a bad/missing signature.  Comparison of digests and signatures is constant time.
* Deterministic apart from ``created_at`` (injectable via ``now``).

Python 3.9 compatible, standard library + ``jsonschema`` (optional).
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from pyspector.evolve.canonical import canonical_json, canonical_sha256

try:  # pragma: no cover - jsonschema is a declared dependency
    import jsonschema  # type: ignore
except ImportError:  # pragma: no cover
    jsonschema = None  # type: ignore

POLICY = "pyspector-recipe-governance"
SCHEMA_VERSION = 1
SCHEMA_FILE = "attestation-v1.schema.json"
KEY_ENV = "PYSPECTOR_ATTEST_KEY"
KEY_FILE_ENV = "PYSPECTOR_ATTEST_KEY_FILE"
SIGNATURE_ALG = "hmac-sha256"
#: Checks every approving attestation must contain and pass (shared with ``governance``).
MANDATORY_CHECKS = ("applicability", "abstraction", "privacy", "preconditions", "proof_gates")
KINDS = ("promotion", "demotion")
DECISIONS = ("approve", "reject")
TOOL_NAME = "pyspector-evolve-peer-review"
EMPTY_MANIFEST_SHA256 = hashlib.sha256(
    json.dumps({"detection": {}, "exploit": {}, "fix": {}}, sort_keys=True, separators=(",", ":")).encode("ascii")
).hexdigest()

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")

__all__ = [
    "POLICY", "SCHEMA_VERSION", "MANDATORY_CHECKS", "Verification", "AttestationError", "artifact_digest",
    "manifest_digest", "create_attestation", "verify_attestation", "sign", "load_key", "attestation_schema",
    "schema_errors", "recipe_attestation", "fixture_counts", "load_attestation", "dump_attestation",
]


class AttestationError(ValueError):
    """An attestation could not be created or parsed."""


@dataclass
class Verification:
    """Outcome of :func:`verify_attestation`.  ``reasons`` are machine-readable failure codes."""

    ok: bool
    reasons: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    signed: bool = False

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "reasons": list(self.reasons), "warnings": list(self.warnings), "signed": self.signed}


# --------------------------------------------------------------------------------------------
# digests
# --------------------------------------------------------------------------------------------

def _recipe_key(recipe: Mapping[str, Any]) -> Tuple[str, str]:
    return str(recipe.get("id", "")), str(recipe.get("kind", ""))


def artifact_digest(recipes: Iterable[Mapping[str, Any]]) -> str:
    """The staged-artifact SHA-256: canonical JSON of every recipe, sorted by ``(id, kind)``, in one array."""
    ordered = sorted((r for r in recipes), key=_recipe_key)
    body = "[" + ",".join(canonical_json(r) for r in ordered) + "]"
    return hashlib.sha256(body.encode("ascii")).hexdigest()


#: Engine-owned fields the canonical form leaves out (they never change a recipe id): the *earned state*.
STATE_FIELDS = ("maturity", "gates", "stats", "evidence", "quarantine")


def recipe_state_sha256(recipe: Mapping[str, Any]) -> str:
    """Digest of a recipe's earned state (maturity, gates, stats, evidence, quarantine).  The artifact SHA covers
    the canonical *content* only; without this digest anyone able to edit the file after review could publish a
    fabricated ``stable`` recipe with fabricated aggregates under a still-valid attestation."""
    body = {k: recipe.get(k) for k in STATE_FIELDS if k in recipe}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                          .encode("ascii")).hexdigest()


def seal_state(att: Mapping[str, Any], recipes: Iterable[Mapping[str, Any]], key: Optional[bytes] = None
               ) -> Dict[str, Any]:
    """A copy of ``att`` whose entries carry the earned-state digest of ``recipes`` (the state ``promote`` wrote),
    re-signed when a key is configured.  ``promote`` calls this so the attestation that reaches ``publish``
    binds the calculated maturity, not just the content."""
    by_key = {_recipe_key(r): recipe_state_sha256(r) for r in recipes}
    sealed: Dict[str, Any] = {k: v for k, v in att.items() if k != "signature"}
    entries = []
    for entry in sealed.get("recipes") or []:
        entry = dict(entry)
        state = by_key.get((str(entry.get("id")), str(entry.get("kind"))))
        if state is not None:
            entry["state_sha256"] = state
        entries.append(entry)
    sealed["recipes"] = entries
    use_key = load_key() if key is None else key
    if use_key:
        sealed["signature"] = {"alg": SIGNATURE_ALG, "value": sign(sealed, use_key)}
    return sealed


def manifest_digest(manifest: Optional[Mapping[str, Any]]) -> str:
    """Digest of the recipe index of a corpus manifest (``recipes: {kind: {id: sha}}``).  Only the index
    counts, so bumping the corpus version or reformatting the file never makes an attestation stale.
    A missing or empty manifest has the digest of the empty index (:data:`EMPTY_MANIFEST_SHA256`)."""
    listed = manifest.get("recipes") if isinstance(manifest, Mapping) else None
    listed = listed if isinstance(listed, Mapping) else {}
    index: Dict[str, Dict[str, str]] = {}
    for kind in ("detection", "exploit", "fix"):
        entries = listed.get(kind)
        entries = entries if isinstance(entries, Mapping) else {}
        index[kind] = {str(i): str(entries[i]) for i in sorted(entries, key=str)}
    body = json.dumps(index, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(body.encode("ascii")).hexdigest()


# --------------------------------------------------------------------------------------------
# signing
# --------------------------------------------------------------------------------------------

def load_key(env: Optional[Mapping[str, str]] = None) -> Optional[bytes]:
    """The HMAC key from ``PYSPECTOR_ATTEST_KEY`` or ``PYSPECTOR_ATTEST_KEY_FILE`` (``None`` if neither).

    An unreadable key file is an error (never silently "no key": that would drop signature
    enforcement)."""
    environ = os.environ if env is None else env
    direct = environ.get(KEY_ENV, "")
    if direct.strip():
        return direct.strip().encode("utf-8")
    path = environ.get(KEY_FILE_ENV, "").strip()
    if path:
        try:
            data = Path(path).read_bytes().strip()
        except OSError:
            raise AttestationError("attestation key file is not readable")
        if not data:
            raise AttestationError("attestation key file is empty")
        return data
    return None


def _signing_payload(att: Mapping[str, Any]) -> bytes:
    body = {k: v for k, v in att.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign(att: Mapping[str, Any], key: bytes) -> str:
    """HMAC-SHA256 hex digest over the canonical JSON of ``att`` without its ``signature``."""
    return hmac.new(key, _signing_payload(att), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------------------------
# schema
# --------------------------------------------------------------------------------------------

_SCHEMA_CACHE: Dict[str, Any] = {}


def attestation_schema() -> Dict[str, Any]:
    if "schema" not in _SCHEMA_CACHE:
        path = Path(__file__).resolve().parent.parent / "schemas" / SCHEMA_FILE
        _SCHEMA_CACHE["schema"] = json.loads(path.read_text(encoding="utf-8"))
    return _SCHEMA_CACHE["schema"]


def schema_errors(att: Any) -> List[str]:
    """JSON-Schema violations of ``att`` (messages never echo values)."""
    if not isinstance(att, Mapping):
        return ["attestation must be a JSON object"]
    if jsonschema is None:  # pragma: no cover
        return ["schema: missing %s" % k for k in attestation_schema()["required"] if k not in att]
    try:
        found = sorted(jsonschema.Draft202012Validator(attestation_schema()).iter_errors(dict(att)),
                       key=lambda e: list(map(str, e.absolute_path)))
    except Exception as exc:
        return ["schema: not representable as JSON (%s)" % type(exc).__name__]
    return ["schema: %s: violates '%s'" % (".".join(str(p) for p in e.absolute_path) or "<root>", e.validator)
            for e in found]


# --------------------------------------------------------------------------------------------
# creation / verification
# --------------------------------------------------------------------------------------------

def _iso_now(now: Optional[float]) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if now is None else now))


def _normalise_checks(checks: Iterable[Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for check in checks:
        if isinstance(check, Mapping):
            name, passed, detail = check.get("name"), check.get("passed"), check.get("detail", "")
        else:
            name, passed, detail = check
        if not isinstance(name, str) or not isinstance(passed, bool):
            raise AttestationError("a check needs a string name and a boolean passed")
        out.append({"name": name, "passed": passed, "detail": str(detail)[:400]})
    return out


def create_attestation(
    recipes: Sequence[Mapping[str, Any]],
    checks: Iterable[Any],
    decision: str,
    *,
    reviewer_tool: str = TOOL_NAME,
    reviewer_version: str = "1",
    base_manifest_sha256: Optional[str] = None,
    kind: str = "promotion",
    fixtures: Optional[Mapping[str, Tuple[int, int]]] = None,
    key: Optional[bytes] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Build (and sign when a key is configured or passed) an attestation for exactly ``recipes``.

    ``fixtures`` maps recipe id -> ``(positive, negative)`` passing-fixture counts verified by the
    review (:func:`fixture_counts` reads them back).  ``key=None`` uses :func:`load_key`.  An
    ``approve`` decision with a failed or missing mandatory check is rejected with
    :class:`AttestationError` - an approving attestation can only be made of passing checks."""
    if decision not in DECISIONS:
        raise AttestationError("decision must be approve or reject")
    if kind not in KINDS:
        raise AttestationError("kind must be promotion or demotion")
    norm_checks = _normalise_checks(checks)
    if decision == "approve":
        by_name = {c["name"]: c for c in norm_checks}
        missing = [n for n in MANDATORY_CHECKS if n not in by_name or not by_name[n]["passed"]]
        if missing or any(not c["passed"] for c in norm_checks):
            raise AttestationError(
                "an approving attestation needs every check passing (%s)" % ", ".join(missing or ["failed check"]))
        if not recipes:
            raise AttestationError("an approving attestation needs at least one recipe")
    entries: List[Dict[str, Any]] = []
    for recipe in sorted(recipes, key=_recipe_key):
        entry: Dict[str, Any] = {"id": str(recipe.get("id", "")), "kind": str(recipe.get("kind", "")),
                                 "sha256": canonical_sha256(recipe),
                                 "state_sha256": recipe_state_sha256(recipe)}
        if fixtures and entry["id"] in fixtures:
            pos, neg = fixtures[entry["id"]]
            entry["positive_fixtures"], entry["negative_fixtures"] = int(pos), int(neg)
        entries.append(entry)
    att: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "policy": POLICY,
        "kind": kind,
        "artifact_sha256": artifact_digest(recipes),
        "recipes": entries,
        "reviewer": {"kind": "tool", "tool": reviewer_tool, "version": reviewer_version},
        "checks": norm_checks,
        "decision": decision,
        "created_at": _iso_now(now),
        "base_manifest_sha256": base_manifest_sha256 or EMPTY_MANIFEST_SHA256,
    }
    errors = schema_errors(att)
    if errors:
        raise AttestationError("attestation violates its schema: %s" % "; ".join(errors[:3]))
    use_key = load_key() if key is None else key
    if use_key:
        att["signature"] = {"alg": SIGNATURE_ALG, "value": sign(att, use_key)}
    return att


def reasons_has_set_mismatch(reasons: Sequence[str]) -> bool:
    return "recipe-set-mismatch" in reasons or "no-staged-recipes" in reasons


def _eq(a: Any, b: Any) -> bool:
    return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


def verify_attestation(
    att: Any,
    staged_recipes: Sequence[Mapping[str, Any]],
    require_signature: Optional[bool] = None,
    *,
    base_manifest_sha256: Optional[str] = None,
    key: Optional[bytes] = None,
    kind: Optional[str] = None,
    require_state: bool = False,
) -> Verification:
    """Does ``att`` justify promoting exactly ``staged_recipes``?

    ``require_signature=None`` means "required iff a key is configured" (env or ``key``);
    ``base_manifest_sha256`` is the digest of the manifest the promotion would be applied to (stale
    attestations fail); ``kind`` (optional) pins promotion/demotion.  Never raises on malformed input."""
    reasons: List[str] = []
    warnings: List[str] = []
    if not isinstance(att, Mapping):
        return Verification(False, ["attestation-missing"])
    reasons.extend(schema_errors(att))
    if att.get("policy") != POLICY:
        reasons.append("attestation-policy")
    if att.get("schema_version") != SCHEMA_VERSION:
        reasons.append("attestation-schema-version")
    if kind is not None and att.get("kind") != kind:
        reasons.append("attestation-kind")
    if att.get("decision") != "approve":
        reasons.append("attestation-not-approved")
    checks = att.get("checks") if isinstance(att.get("checks"), list) else []
    by_name = {c.get("name"): c for c in checks if isinstance(c, Mapping)}
    for name in MANDATORY_CHECKS:
        entry = by_name.get(name)
        if entry is None or entry.get("passed") is not True:
            reasons.append("attestation-check-failed:%s" % name)
    if any(isinstance(c, Mapping) and c.get("passed") is not True for c in checks):
        reasons.append("attestation-has-failed-check")
    reviewer = att.get("reviewer")
    if not (isinstance(reviewer, Mapping) and reviewer.get("kind") == "tool" and reviewer.get("tool")):
        reasons.append("attestation-reviewer-missing")

    # binding to the exact artifact -------------------------------------------------------------
    recipes: List[Mapping[str, Any]] = []
    try:
        recipes = list(staged_recipes)
        actual = artifact_digest(recipes)
        per_recipe = {_recipe_key(r): canonical_sha256(r) for r in recipes}
    except (TypeError, ValueError, AttributeError):
        actual, per_recipe = "", {}
        reasons.append("staged-recipes-unreadable")
    if not recipes:
        reasons.append("no-staged-recipes")
    claimed_sha = att.get("artifact_sha256")
    if not (isinstance(claimed_sha, str) and _SHA_RE.match(claimed_sha)) or not actual or not _eq(claimed_sha, actual):
        reasons.append("artifact-sha-mismatch")
    listed = att.get("recipes") if isinstance(att.get("recipes"), list) else []
    listed_map: Dict[Tuple[str, str], str] = {}
    for item in listed:
        if isinstance(item, Mapping):
            listed_map[(str(item.get("id")), str(item.get("kind")))] = str(item.get("sha256"))
    if len(listed_map) != len(listed) or set(listed_map) != set(per_recipe):
        reasons.append("recipe-set-mismatch")
    else:
        for key_, sha in per_recipe.items():
            if not _eq(listed_map[key_], sha):
                reasons.append("recipe-sha-mismatch")
                break

    if require_state and not reasons_has_set_mismatch(reasons):
        states = {(str(i.get("id")), str(i.get("kind"))): i.get("state_sha256")
                  for i in listed if isinstance(i, Mapping)}
        for recipe in recipes:
            claimed = states.get(_recipe_key(recipe))
            if not (isinstance(claimed, str) and _SHA_RE.match(claimed)):
                reasons.append("recipe-state-missing")
                break
            if not _eq(claimed, recipe_state_sha256(recipe)):
                reasons.append("recipe-state-mismatch")
                break

    # freshness --------------------------------------------------------------------------------
    if base_manifest_sha256 is not None and not _eq(att.get("base_manifest_sha256"), base_manifest_sha256):
        reasons.append("stale-base-manifest")

    # signature --------------------------------------------------------------------------------
    use_key: Optional[bytes]
    try:
        use_key = load_key() if key is None else key
    except AttestationError:
        use_key = None
        reasons.append("signature-key-unreadable")
    required = bool(use_key) if require_signature is None else bool(require_signature)
    signature = att.get("signature")
    signed = False
    if required and not use_key:
        reasons.append("signature-key-unavailable")
    elif required and not isinstance(signature, Mapping):
        reasons.append("signature-missing")
    elif isinstance(signature, Mapping):
        if not use_key:
            warnings.append("signature-present-but-unverifiable")
        elif signature.get("alg") != SIGNATURE_ALG or not _eq(signature.get("value"), sign(att, use_key)):
            reasons.append("signature-invalid")
        else:
            signed = True
    return Verification(not reasons, sorted(set(reasons)), warnings, signed)


# --------------------------------------------------------------------------------------------
# helpers used by promote / peer_review
# --------------------------------------------------------------------------------------------

def fixture_counts(att: Mapping[str, Any]) -> Dict[str, Tuple[int, int]]:
    """``{recipe id: (positive, negative)}`` passing-fixture counts recorded by the review."""
    out: Dict[str, Tuple[int, int]] = {}
    for item in att.get("recipes") or []:
        if isinstance(item, Mapping) and "positive_fixtures" in item:
            out[str(item.get("id"))] = (int(item.get("positive_fixtures", 0)), int(item.get("negative_fixtures", 0)))
    return out


def recipe_attestation(att: Mapping[str, Any], recipe: Mapping[str, Any]) -> Dict[str, Any]:
    """The per-recipe form ``governance.attestation_errors`` understands, derived from a set attestation.

    Only call this for an attestation that passed :func:`verify_attestation` for a set containing
    ``recipe``; the result is bound to the recipe's own canonical SHA-256."""
    by_name = {c.get("name"): c.get("passed") is True for c in att.get("checks") or [] if isinstance(c, Mapping)}
    reviewer = att.get("reviewer") if isinstance(att.get("reviewer"), Mapping) else {}
    return {
        "schema_version": SCHEMA_VERSION,
        "policy": POLICY,
        "approved": att.get("decision") == "approve",
        "recipe_sha256": canonical_sha256(recipe),
        "reviewer": {"id": "%s/%s" % (reviewer.get("tool", ""), reviewer.get("version", ""))},
        "checks": {name: by_name.get(name, False) for name in MANDATORY_CHECKS},
    }


def load_attestation(source: Union[str, Path, Mapping[str, Any]]) -> Dict[str, Any]:
    if isinstance(source, Mapping):
        return copy.deepcopy(dict(source))
    if not isinstance(source, (str, os.PathLike)):
        raise AttestationError("attestation must be a mapping or a file path")
    try:
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise AttestationError("attestation is not readable JSON")
    if not isinstance(data, dict):
        raise AttestationError("attestation must be a JSON object")
    return data


def dump_attestation(att: Mapping[str, Any]) -> str:
    return json.dumps(att, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
