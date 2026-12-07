"""Planning helpers of the verification engine: strategy hints, attempt budget, plan identity, merging.

Purpose
    Exploit recipes (``pyspector.evolve``) contribute *hints* - ordered allowlisted operator ids plus
    preferred request variants.  This module holds the data model of a hint, the bounded attempt budget,
    the deterministic plan fingerprint / id, and the merge that puts recipe-driven plans first while
    keeping the native plans as the fallback.

Invariants
    * A hint never carries code; ``operators`` are validated against the allowlist in
      :mod:`pyspector.verify.recipes_runtime` before they are used (this module only stores them).
    * The plan fingerprint is independent of the fresh per-run values (canary tokens, canary directory,
      oracle URL): two plans with the same shape have the same fingerprint, so duplicates are detected
      even though every plan carries new canaries.
    * ``plan_id`` is a pure function of ``(finding_id, fingerprint)``.
    * :func:`merge_plans` returns at most ``budget`` plans, recipe-driven plans first, never contains two
      plans with the same fingerprint and - when the native list is non-empty - always keeps at least
      one native plan (the fallback) even if recipe hints alone would fill the budget.

Python 3.9 compatible.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from pyspector.findings.model import REQUEST_ENCODINGS, FindingDescriptor
from pyspector.verify.models import ExploitPlan, SinkTarget

#: Maturities whose hints may be used at runtime (``candidate`` only in trusted evolution runs).
ACTIVE_MATURITIES = ("stable",)
CANDIDATE_MATURITY = "candidate"
INERT_MATURITIES = ("guidance", "quarantined")

_TOKEN_RE = re.compile(r"\bpys[0-9a-f]{8,}\b")
_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9_.:-]")


# --------------------------------------------------------------------------------------------
# hints and budget
# --------------------------------------------------------------------------------------------

@dataclass
class StrategyHint:
    """One recipe's contribution to the strategy of one finding.

    ``operators`` are allowlisted exploit-operator ids applied in order; ``variants`` is a preferred
    ordering of native request variants (``query``, ``json`` ...); ``params`` holds per-operator
    parameters keyed by operator id (``{"select-payload-family": {"family": "substitution"}}``);
    ``payload_family`` / ``oracle_family`` are shortcuts for the two select-* operators.
    """

    recipe_id: str
    operators: List[str] = field(default_factory=list)
    maturity: str = "stable"
    variants: List[str] = field(default_factory=list)
    params: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    payload_family: Optional[str] = None
    oracle_family: Optional[str] = None
    priority: float = 0.0                  # higher first; ties broken by recipe id (deterministic)

    def fingerprint(self) -> str:
        blob = json.dumps(
            {"o": list(self.operators), "v": list(self.variants), "p": self.params,
             "pf": self.payload_family, "of": self.oracle_family},
            sort_keys=True, default=str, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recipe_id": self.recipe_id, "operators": list(self.operators), "maturity": self.maturity,
            "variants": list(self.variants), "params": dict(self.params),
            "payload_family": self.payload_family, "oracle_family": self.oracle_family,
            "priority": self.priority,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "StrategyHint":
        return cls(
            recipe_id=str(data.get("recipe_id", "")),
            operators=[str(o) for o in (data.get("operators") or [])],
            maturity=str(data.get("maturity", "stable")),
            variants=[str(v) for v in (data.get("variants") or [])],
            params={str(k): dict(v) for k, v in (data.get("params") or {}).items() if isinstance(v, dict)},
            payload_family=data.get("payload_family"),
            oracle_family=data.get("oracle_family"),
            priority=float(data.get("priority") or 0.0),
        )


def as_strategy_hint(hint: Any) -> StrategyHint:
    """``hint`` as a :class:`StrategyHint` the engine can use.

    A :class:`StrategyHint` is returned unchanged.  Anything else is read as a corpus hint
    (``pyspector.evolve.corpus.ExploitHint``: ``recipe_id``, ``operators``, ``maturity``, ``score`` and a
    ``params`` dict carrying ``payload_family`` / ``oracle_family``): the score becomes the priority and the two
    family shortcuts become the parameters of ``select-payload-family`` / ``select-oracle-family``.  A select
    operator without a usable family (``native`` or absent) is dropped - the engine would reject a hint whose
    operator lacks its parameter.  Pure; the input is not modified."""
    if isinstance(hint, StrategyHint):
        return hint
    operators = [str(o) for o in (getattr(hint, "operators", None) or [])]
    raw = getattr(hint, "params", None)
    raw = dict(raw) if isinstance(raw, dict) else {}
    params: Dict[str, Dict[str, Any]] = {}
    for operator, key in (("select-payload-family", "payload_family"), ("select-oracle-family", "oracle_family")):
        if operator in operators:
            family = raw.get(key)
            if family and family != "native":
                params[operator] = {"family": family}
            else:
                operators.remove(operator)
    return StrategyHint(
        recipe_id=str(getattr(hint, "recipe_id", "") or ""), operators=operators,
        maturity=str(getattr(hint, "maturity", "stable") or "stable"), params=params,
        priority=float(getattr(hint, "score", getattr(hint, "priority", 0.0)) or 0.0))


def usable_hints(hints: Iterable[Any], *, allow_candidate: bool = False
                 ) -> Tuple[List[StrategyHint], List[Tuple[StrategyHint, str]]]:
    """Split ``hints`` into ``(usable, rejected)`` by recipe maturity, ordered deterministically.

    ``stable`` hints are always usable, ``candidate`` ones only with ``allow_candidate``; ``guidance``
    (inert), ``quarantined`` (disabled) and unknown maturities are rejected with a reason.  Hints with
    the same fingerprint are collapsed (first wins).  Corpus hints are accepted and converted
    (:func:`as_strategy_hint`).
    """
    usable: List[StrategyHint] = []
    rejected: List[Tuple[StrategyHint, str]] = []
    seen = set()
    ordered = sorted((as_strategy_hint(h) for h in hints), key=lambda h: (-float(h.priority), h.recipe_id, h.fingerprint()))
    for hint in ordered:
        if not hint.recipe_id:
            rejected.append((hint, "hint without a recipe id"))
        elif hint.maturity in ACTIVE_MATURITIES or (allow_candidate and hint.maturity == CANDIDATE_MATURITY):
            if hint.fingerprint() in seen:
                rejected.append((hint, "duplicate hint"))
                continue
            seen.add(hint.fingerprint())
            usable.append(hint)
        elif hint.maturity in INERT_MATURITIES:
            rejected.append((hint, "maturity %r is not usable at runtime" % hint.maturity))
        elif hint.maturity == CANDIDATE_MATURITY:
            rejected.append((hint, "candidate recipes are only used in trusted evolution runs"))
        else:
            rejected.append((hint, "unknown maturity %r" % hint.maturity))
    return usable, rejected


@dataclass
class StrategyBudget:
    """Bounded number of exploit attempts for one finding."""

    max_attempts: int
    used: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.max_attempts, int) or isinstance(self.max_attempts, bool) or self.max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer, got %r" % (self.max_attempts,))

    @property
    def remaining(self) -> int:
        return max(self.max_attempts - self.used, 0)

    @property
    def exhausted(self) -> bool:
        return self.remaining == 0

    def consume(self, n: int = 1) -> bool:
        """Spend ``n`` attempts; ``False`` (nothing spent) if fewer than ``n`` remain."""
        if n < 0 or self.remaining < n:
            return False
        self.used += n
        return True


# --------------------------------------------------------------------------------------------
# sink target
# --------------------------------------------------------------------------------------------

def sink_target_for(descriptor: FindingDescriptor) -> SinkTarget:
    """The :class:`SinkTarget` the probe must observe for ``descriptor``.

    ``sink_id`` is the finding id (stable, unique per finding).  The file is the sink location's file,
    falling back to the finding's file path.
    """
    loc = descriptor.sink.location
    arg = descriptor.sink.argument
    return SinkTarget(
        sink_id=descriptor.finding_id,
        file=(loc.file or descriptor.file_path).replace("\\", "/"),
        line=int(loc.line or descriptor.line_number or 0),
        call=descriptor.sink.call,
        end_line=loc.end_line,
        argument_index=arg.index,
        argument_keyword=arg.keyword,
        function=descriptor.sink.function,
        col=loc.col if loc.line else None,
        end_col=loc.end_col,
    )


# --------------------------------------------------------------------------------------------
# fingerprints and ids
# --------------------------------------------------------------------------------------------

def normalise_text(text: str, extra: Sequence[str] = ()) -> str:
    """Replace per-run values (canary tokens, extra literals such as the canary dir) by placeholders."""
    for i, literal in enumerate(sorted({e for e in extra if e}, key=len, reverse=True)):
        text = text.replace(literal, "<run%d>" % i)
    return _TOKEN_RE.sub("<canary>", text)


def plan_fingerprint(plan: ExploitPlan) -> str:
    """Deterministic shape hash of ``plan`` (independent of fresh canaries / paths / URLs)."""
    params = plan.oracle.params or {}
    extra: List[str] = [str(params.get(k)) for k in ("canary_dir", "oracle_url") if params.get(k)]
    extra += [str(t) for t in (params.get("tokens") or [])]
    body = {
        "family": plan.family,
        "verifier": plan.verifier,
        "sink": [plan.sink.file, plan.sink.call, plan.sink.argument_index, plan.sink.argument_keyword],
        "oracle": plan.oracle.kind,
        "setup": [r.to_dict() for r in plan.setup],
        "request": plan.request.to_dict(),
        "controls": [[c.name, c.kind, c.request.to_dict()] for c in plan.controls],
        "operators": list(plan.operators),
        "shape": {k: v for k, v in sorted(plan.shape.items()) if k != "strategy"},
    }
    blob = normalise_text(json.dumps(body, sort_keys=True, default=str, separators=(",", ":")), extra)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:24]


def make_plan_id(finding_id: str, fingerprint: str) -> str:
    return "plan-" + hashlib.sha256(("%s|%s" % (finding_id, fingerprint)).encode("utf-8")).hexdigest()[:16]


def assign_plan_ids(plans: Iterable[ExploitPlan]) -> List[ExploitPlan]:
    """Set ``plan_id`` on each plan from its fingerprint; returns the plans as a list."""
    out = list(plans)
    for plan in out:
        plan.plan_id = make_plan_id(plan.finding_id, plan_fingerprint(plan))
    return out


# --------------------------------------------------------------------------------------------
# ordering and merging
# --------------------------------------------------------------------------------------------

def order_variants(native: Sequence[str], hints: Sequence[StrategyHint] = ()) -> List[str]:
    """Native request variants reordered by hints: hint-preferred variants first (in hint order, only
    known encodings), then every remaining native variant in native order.  Nothing native is lost."""
    ordered: List[str] = []
    for hint in hints:
        for variant in hint.variants:
            if variant in REQUEST_ENCODINGS or variant in native:
                if variant not in ordered:
                    ordered.append(variant)
    for variant in native:
        if variant not in ordered:
            ordered.append(variant)
    return ordered


def merge_plans(native: Sequence[ExploitPlan], hinted: Sequence[ExploitPlan],
                budget: "StrategyBudget | int") -> List[ExploitPlan]:
    """Merge recipe-driven ``hinted`` plans with the ``native`` plans inside ``budget``.

    Order: hinted first, then native; duplicates (same fingerprint) are dropped, the first occurrence
    wins so a recipe that rediscovers a native plan keeps its attribution.  When the budget cuts the
    list, one slot is reserved for the first native plan (``native order is always the fallback``) unless a
    hinted plan already equals a native plan.
    """
    limit = budget.remaining if isinstance(budget, StrategyBudget) else int(budget)
    if limit <= 0:
        return []
    native_fps = [plan_fingerprint(p) for p in native]
    native_set = set(native_fps)
    seen = set()
    ordered: List[Tuple[ExploitPlan, str]] = []
    for plan in list(hinted) + list(native):
        fp = plan_fingerprint(plan)
        if fp in seen:
            continue
        seen.add(fp)
        ordered.append((plan, fp))
    if len(ordered) <= limit:
        return [p for p, _ in ordered]
    selected = ordered[:limit]
    if native and not any(fp in native_set for _, fp in selected):
        fallback = next(item for item in ordered if item[1] in native_set)
        selected[-1] = fallback
    return [p for p, _ in selected]


def rebind_plan(plan: ExploitPlan, replacements: Sequence[Tuple[str, str]]) -> ExploitPlan:
    """A copy of ``plan`` with every ``old`` substring of every string value replaced by ``new``.

    Used to replay a stored plan against another tree/sandbox: fresh canary tokens, the new canary
    directory and the new oracle URL are substituted structurally (never through the JSON text, so
    escaping cannot break).  ``replacements`` are applied longest-``old`` first; empty ``old`` values
    are ignored.
    """
    pairs = sorted(((o, n) for o, n in replacements if o), key=lambda p: len(p[0]), reverse=True)

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            for old, new in pairs:
                value = value.replace(old, new)
            return value
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        return value

    return ExploitPlan.from_dict(walk(plan.to_dict()))


def strategy_name(plan: ExploitPlan) -> str:
    """Human/telemetry label: ``native:<variant>:<payload>``, ``recipe:<id>:<variant>:<payload>`` or
    ``ai:<lane>:<variant>:<payload>`` (a shape suggested by an AI exploit lane)."""
    variant = plan.shape.get("variant") or plan.request.encoding
    payload = plan.shape.get("payload", "")
    tail = ":".join(x for x in (variant, payload) if x)
    if plan.shape.get("ai_lane"):
        return "ai:%s:%s" % (_ID_SAFE_RE.sub("_", plan.shape["ai_lane"]), tail)
    if plan.recipes:
        return "recipe:%s:%s" % (_ID_SAFE_RE.sub("_", plan.recipes[0]), tail)
    return "native:%s" % tail
