"""Anonymous outcome events and their aggregation per recipe / applicability signature.

Every verification or fix attempt that consulted a recipe yields one :class:`OutcomeEvent`.  Events
are *private run evidence* (they may carry the repository identity and partition label that the
governance gates need); only the aggregate counters produced here (:meth:`RecipeStats.to_dict`) are
ever written into a public recipe's ``stats``.

Invariants:

* Counters are monotone and consistent by construction: ``oracle_verified`` implies ``sink_reached``
  implies ``attempted`` implies ``matched``; ``fix_proven`` implies ``fix_materialized`` implies
  ``attempted``; ``accelerated`` implies ``oracle_verified``; ``timed_out`` implies ``attempted``.
  The persisted shape therefore always satisfies :mod:`pyspector.evolve.schema`.
* A **reviewed false positive never increments a positive counter** (``sink_reached``,
  ``oracle_verified``, ``accelerated``, ``fix_materialized``, ``fix_proven``, ``detected``).  Its cost
  (matched/attempted/timed_out/duration) is still recorded, and when the recipe had claimed success it
  counts as a ``false_matches``.
* ``independent_shapes`` counts structurally different *repositories*, not repeated runs: it is a
  maximum bipartite matching between distinct repositories and distinct shape signatures over positive
  passes (:func:`independent_shape_count`).
* Aggregation is deterministic (sorted keys, no clocks, no randomness).

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from pyspector.evolve import operator_ids as ids

POSITIVE_FLAGS = ("sink_reached", "oracle_verified", "accelerated", "fix_materialized", "fix_proven", "detected")
BOOL_FLAGS = (
    "matched", "attempted", "timed_out", "reviewed_false_positive", "regression", "unsafe", "false_match",
    "benign_regression", "published", "benign_preserved_failed",
) + POSITIVE_FLAGS
LABELS = ("positive", "negative", "unknown")
PARTITIONS = ("train", "holdout")

#: Event aliases accepted by :meth:`OutcomeEvent.from_dict` (JSSpector ``recipe_event`` spelling).
_EVENT_ALIASES = {
    "match": "matched", "matched": "matched", "attempt": "attempted", "attempted": "attempted",
    "sink_reached": "sink_reached", "oracle_verified": "oracle_verified", "accelerated": "accelerated",
    "fix_materialized": "fix_materialized", "fix_proven": "fix_proven", "detected": "detected",
    "timeout": "timed_out", "timed_out": "timed_out",
}


@dataclass
class OutcomeEvent:
    """One outcome of consulting one recipe on one finding."""

    recipe_id: str
    kind: str = "exploit"                       # detection | exploit | fix
    # aggregate-safe facts
    matched: bool = False
    attempted: bool = False
    sink_reached: bool = False
    oracle_verified: bool = False
    accelerated: bool = False
    fix_materialized: bool = False
    fix_proven: bool = False
    detected: bool = False
    timed_out: bool = False
    rejected: Optional[str] = None              # one of REJECTION_REASONS
    duration_s: float = 0.0
    docker_minutes: float = 0.0
    repository_shape: Optional[str] = None      # anonymous structural signature of the repository
    applicability: Optional[Dict[str, str]] = None
    # review / safety signals
    reviewed_false_positive: bool = False
    regression: bool = False                    # regression of an existing behaviour / stable recipe
    unsafe: bool = False                        # unsafe behaviour observed
    false_match: bool = False                   # explicit false-match report
    benign_regression: bool = False             # a benign control broke
    published: bool = False                     # the result was published (used on negative cases)
    benign_preserved_failed: bool = False       # fix: the benign control was not preserved
    # PRIVATE correlation / evaluation fields: used by governance, never written into a recipe
    repository: Optional[str] = None
    partition: Optional[str] = None             # train | holdout
    label: Optional[str] = None                 # positive | negative | unknown
    run_id: Optional[str] = None
    finding_id: Optional[str] = None

    # -- construction -----------------------------------------------------------------------
    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OutcomeEvent":
        known = {f.name for f in fields(cls)}
        kwargs: Dict[str, Any] = {}
        for key, value in data.items():
            if key in known:
                kwargs[key] = value
        emitted = _EVENT_ALIASES.get(str(data.get("recipe_event", data.get("event", ""))))
        if emitted:
            kwargs[emitted] = True
        kwargs["recipe_id"] = str(kwargs.get("recipe_id", ""))
        kwargs["kind"] = str(kwargs.get("kind", data.get("recipe_kind", "exploit")))
        for flag in BOOL_FLAGS:
            if flag in kwargs:
                kwargs[flag] = kwargs[flag] is True
        for num in ("duration_s", "docker_minutes"):
            try:
                kwargs[num] = max(0.0, float(kwargs.get(num, 0.0) or 0.0))
            except (TypeError, ValueError):
                kwargs[num] = 0.0
        if "duration_ms" in data and "duration_s" not in data:
            try:
                kwargs["duration_s"] = max(0.0, float(data["duration_ms"]) / 1000.0)
            except (TypeError, ValueError):
                pass
        if kwargs.get("rejected") not in ids.REJECTION_REASONS:
            kwargs["rejected"] = None
        if kwargs.get("label") not in LABELS:
            kwargs["label"] = None
        if kwargs.get("partition") not in PARTITIONS:
            kwargs["partition"] = None
        for key in ("repository_shape", "repository", "run_id", "finding_id"):
            if kwargs.get(key) is not None:
                kwargs[key] = str(kwargs[key])
        app = kwargs.get("applicability")
        kwargs["applicability"] = {str(k): str(v) for k, v in app.items() if v is not None} if isinstance(app, Mapping) else None
        return cls(**kwargs)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if value is None or value is False or value == 0.0:
                continue
            out[f.name] = value
        return out

    # -- semantics --------------------------------------------------------------------------
    def normalized(self) -> "OutcomeEvent":
        """Copy with the implication chain closed (see module docstring)."""
        e = OutcomeEvent(**{f.name: getattr(self, f.name) for f in fields(self)})
        if e.accelerated:
            e.oracle_verified = True
        if e.oracle_verified:
            e.sink_reached = True
        if e.sink_reached:
            e.attempted = True
        if e.fix_proven:
            e.fix_materialized = True
        if e.fix_materialized or e.timed_out:
            e.attempted = True
        if e.attempted or e.detected:
            e.matched = True
        return e

    def claimed_success(self) -> bool:
        """Whether the event carries any positive outcome claim."""
        return any(getattr(self, f) for f in POSITIVE_FLAGS)

    def passed(self, kind: Optional[str] = None) -> bool:
        """A causal positive pass for this recipe kind (reviewed false positives never pass).  ``kind``
        overrides the event's own kind (the recipe being evaluated is authoritative)."""
        if self.reviewed_false_positive:
            return False
        e = self.normalized()
        kind = kind or e.kind
        if kind == "exploit":
            return e.sink_reached and e.oracle_verified
        if kind == "fix":
            return e.fix_proven and not e.benign_preserved_failed
        return e.detected

    def is_regression(self) -> bool:
        return self.regression or self.unsafe or self.benign_regression or self.benign_preserved_failed


# --------------------------------------------------------------------------------------------
# Event utilities
# --------------------------------------------------------------------------------------------

def as_events(items: Iterable[Union["OutcomeEvent", Mapping[str, Any]]]) -> List[OutcomeEvent]:
    out: List[OutcomeEvent] = []
    for item in items:
        if isinstance(item, OutcomeEvent):
            out.append(item)
        elif isinstance(item, Mapping):
            out.append(OutcomeEvent.from_dict(item))
        else:
            raise TypeError("events must be OutcomeEvent or mapping, got %s" % type(item).__name__)
    return out


def collapse_events(events: Iterable[Union[OutcomeEvent, Mapping[str, Any]]]) -> List[OutcomeEvent]:
    """Join the progress events of one causal proof (same recipe, repository and run/finding key).

    The verifier emits match, attempt, sink/oracle and fix events separately; a promotion decision must
    require the gates on the *same* finding rather than combine unrelated observations.  Events without
    a ``run_id``/``finding_id`` correlation key stay separate."""
    grouped: Dict[Tuple[Any, ...], OutcomeEvent] = {}
    order: List[Union[Tuple[Any, ...], int]] = []
    singles: Dict[int, OutcomeEvent] = {}
    for index, event in enumerate(as_events(events)):
        key_part = event.finding_id or event.run_id
        if not key_part:
            singles[index] = event
            order.append(index)
            continue
        key = (event.recipe_id, event.repository, event.partition, event.label, event.finding_id, event.run_id)
        target = grouped.get(key)
        if target is None:
            grouped[key] = OutcomeEvent(**{f.name: getattr(event, f.name) for f in fields(OutcomeEvent)})
            order.append(key)
            continue
        for f in fields(OutcomeEvent):
            value = getattr(event, f.name)
            current = getattr(target, f.name)
            if f.name in BOOL_FLAGS:
                setattr(target, f.name, bool(current or value))
            elif f.name in ("duration_s", "docker_minutes"):
                setattr(target, f.name, max(current, value))
            elif current in (None, "", {}) and value not in (None, ""):
                setattr(target, f.name, value)
    out: List[OutcomeEvent] = []
    for item in order:
        out.append(singles[item] if isinstance(item, int) else grouped[item])  # type: ignore[index]
    return out


def independent_shape_count(events: Iterable[Union[OutcomeEvent, Mapping[str, Any]]], kind: Optional[str] = None) -> int:
    """Number of *independent repository shapes* among positive passes.

    Builds the bipartite graph repository -- shape over events that passed, and returns the size of a
    maximum matching: the largest set of (repository, shape) pairs with pairwise-distinct repositories
    AND pairwise-distinct shapes.  Repeated runs of one repository, or one repository exhibiting two
    shapes, therefore count once; two repositories sharing one shape count once."""
    graph: Dict[str, set] = {}
    for event in as_events(events):
        if not event.passed(kind) or not event.repository or not event.repository_shape:
            continue
        graph.setdefault(event.repository.casefold(), set()).add(event.repository_shape)
    match_of_shape: Dict[str, str] = {}

    def augment(repo: str, seen: set) -> bool:
        for shape in sorted(graph[repo]):
            if shape in seen:
                continue
            seen.add(shape)
            owner = match_of_shape.get(shape)
            if owner is None or augment(owner, seen):
                match_of_shape[shape] = repo
                return True
        return False

    return sum(1 for repo in sorted(graph) if augment(repo, set()))


def applicability_signature(applicability: Optional[Mapping[str, Any]]) -> str:
    """Stable string key of an applicability dict (``class|sink_family|source_kind|entry|flow|framework``)."""
    app = applicability or {}
    parts = [str(app.get(k) or "*") for k in ("class", "sink_family", "source_kind", "entry_shape", "flow_shape", "framework")]
    return "|".join(parts)


# --------------------------------------------------------------------------------------------
# Aggregation
# --------------------------------------------------------------------------------------------

@dataclass
class RecipeStats:
    """Aggregate counters for one recipe (or one applicability signature)."""

    kind: str = "exploit"
    matched: int = 0
    attempted: int = 0
    sink_reached: int = 0
    oracle_verified: int = 0
    accelerated: int = 0
    fix_materialized: int = 0
    fix_proven: int = 0
    detected: int = 0
    timed_out: int = 0
    duration_s: float = 0.0
    docker_minutes: float = 0.0
    regressions: int = 0
    false_matches: int = 0
    independent_shapes: int = 0
    reviewed_false_positives: int = 0
    rejected: Dict[str, int] = field(default_factory=dict)

    def add(self, event: OutcomeEvent) -> None:
        e = event.normalized()
        self.matched += int(e.matched)
        self.attempted += int(e.attempted)
        self.timed_out += int(e.timed_out)
        self.duration_s += e.duration_s
        self.docker_minutes += e.docker_minutes
        if e.rejected in ids.REJECTION_REASONS:
            self.rejected[e.rejected] = self.rejected.get(e.rejected, 0) + 1
        false_match = e.false_match
        if e.reviewed_false_positive:
            self.reviewed_false_positives += 1
            false_match = false_match or e.claimed_success()
        else:
            for flag in POSITIVE_FLAGS:
                if getattr(e, flag):
                    setattr(self, flag, getattr(self, flag) + 1)
        if false_match:
            self.false_matches += 1
        if e.is_regression():
            self.regressions += 1

    def success_count(self) -> int:
        return {"exploit": self.oracle_verified, "fix": self.fix_proven, "detection": self.detected}.get(self.kind, 0)

    def to_dict(self) -> Dict[str, Any]:
        """The persisted, closed ``stats`` object of a recipe of ``self.kind`` (schema-valid)."""
        out: Dict[str, Any] = {
            "matched": self.matched,
            "attempted": self.attempted,
            "timed_out": self.timed_out,
            "independent_shapes": self.independent_shapes,
            "regressions": self.regressions,
            "false_matches": self.false_matches,
            "duration_s": round(self.duration_s, 3),
            "docker_minutes": round(self.docker_minutes, 3),
        }
        for name in {"exploit": ("sink_reached", "oracle_verified", "accelerated"),
                     "fix": ("fix_materialized", "fix_proven"), "detection": ("detected",)}.get(self.kind, ()):
            out[name] = getattr(self, name)
        if self.rejected:
            out["rejected"] = {k: self.rejected[k] for k in sorted(self.rejected)}
        return out


def aggregate(events: Iterable[Union[OutcomeEvent, Mapping[str, Any]]], *, collapse: bool = False) -> Dict[str, RecipeStats]:
    """Per-recipe aggregation (keyed by recipe id, sorted).  ``collapse`` first joins correlated events."""
    items = collapse_events(events) if collapse else as_events(events)
    by_recipe: Dict[str, List[OutcomeEvent]] = {}
    for event in items:
        if event.recipe_id:
            by_recipe.setdefault(event.recipe_id, []).append(event)
    out: Dict[str, RecipeStats] = {}
    for recipe_id in sorted(by_recipe):
        group = by_recipe[recipe_id]
        stats = RecipeStats(kind=group[0].kind)
        for event in group:
            stats.add(event)
        stats.independent_shapes = independent_shape_count(group)
        out[recipe_id] = stats
    return out


def aggregate_by_applicability(events: Iterable[Union[OutcomeEvent, Mapping[str, Any]]]) -> Dict[str, RecipeStats]:
    """Aggregation per applicability signature (events without ``applicability`` are skipped)."""
    groups: Dict[str, List[OutcomeEvent]] = {}
    for event in as_events(events):
        if event.applicability:
            groups.setdefault(applicability_signature(event.applicability), []).append(event)
    out: Dict[str, RecipeStats] = {}
    for sig in sorted(groups):
        stats = RecipeStats(kind=groups[sig][0].kind)
        for event in groups[sig]:
            stats.add(event)
        stats.independent_shapes = independent_shape_count(groups[sig])
        out[sig] = stats
    return out


def merge_stats(prior: Optional[Mapping[str, Any]], new: RecipeStats) -> Dict[str, Any]:
    """Add ``new`` counters onto a recipe's persisted ``stats`` (``independent_shapes`` takes the max,
    since shape independence is not additive across batches)."""
    prior = dict(prior or {})
    base = new.to_dict()
    merged: Dict[str, Any] = {}
    for key, value in base.items():
        if key == "rejected":
            continue
        before = prior.get(key, 0)
        if key == "independent_shapes":
            merged[key] = max(int(before), int(value))
        elif key in ("duration_s", "docker_minutes"):
            merged[key] = round(float(before) + float(value), 3)
        else:
            merged[key] = int(before) + int(value)
    rejected: Dict[str, int] = dict(prior.get("rejected") or {})
    for reason, count in (base.get("rejected") or {}).items():
        rejected[reason] = int(rejected.get(reason, 0)) + int(count)
    if rejected:
        merged["rejected"] = {k: rejected[k] for k in sorted(rejected)}
    return merged


# --------------------------------------------------------------------------------------------
# Scheduling helpers (smoothed rates; ranking itself lives in evolve.scheduling)
# --------------------------------------------------------------------------------------------

DEFAULT_COST_S = 600.0


def smoothed_success_rate(stats: Optional[RecipeStats], *, prior_successes: float = 1.0, prior_trials: float = 2.0) -> float:
    """Laplace-smoothed success rate: a tiny sample can never dominate."""
    if stats is None:
        return prior_successes / prior_trials
    return (stats.success_count() + prior_successes) / (stats.attempted + prior_trials)


def expected_cost_s(stats: Optional[RecipeStats]) -> float:
    """Mean seconds per attempt; an untried recipe gets a pessimistic default."""
    if stats is None or stats.attempted == 0:
        return DEFAULT_COST_S
    return max(1.0, stats.duration_s / stats.attempted)


def expected_utility(stats: Optional[RecipeStats], *, confidence: float = 1.0) -> float:
    """``smoothed success x applicability confidence / expected cost`` (deterministic)."""
    return smoothed_success_rate(stats) * max(0.0, min(1.0, confidence)) / expected_cost_s(stats)


# --------------------------------------------------------------------------------------------
# Private event store
# --------------------------------------------------------------------------------------------

class StatsStore:
    """Thread-safe in-memory event list with optional append-only JSONL persistence.

    The JSONL file holds *private* events (repository identities, partitions): keep it in the run
    state directory, never inside the packaged corpus."""

    def __init__(self, path: Optional[Union[str, Path]] = None) -> None:
        self._lock = threading.Lock()
        self._events: List[OutcomeEvent] = []
        self._path = Path(path) if path is not None else None
        if self._path is not None and self._path.exists():
            self._events.extend(self.load(self._path))

    @staticmethod
    def load(path: Union[str, Path]) -> List[OutcomeEvent]:
        out: List[OutcomeEvent] = []
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if isinstance(data, Mapping):
                out.append(OutcomeEvent.from_dict(data))
        return out

    @property
    def events(self) -> List[OutcomeEvent]:
        with self._lock:
            return list(self._events)

    def record(self, event: Union[OutcomeEvent, Mapping[str, Any]]) -> OutcomeEvent:
        ev = event if isinstance(event, OutcomeEvent) else OutcomeEvent.from_dict(event)
        with self._lock:
            self._events.append(ev)
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(ev.to_dict(), sort_keys=True) + "\n")
        return ev

    def aggregate(self) -> Dict[str, RecipeStats]:
        return aggregate(self.events)


def max_stats(prior: Optional[Mapping[str, Any]], new: RecipeStats) -> Dict[str, Any]:
    """Idempotent combination: per-counter maximum of the persisted ``stats`` and a recomputation from
    the *full* private event log (re-evaluating the same events twice never double counts)."""
    prior = dict(prior or {})
    base = new.to_dict()
    merged: Dict[str, Any] = {}
    for key, value in base.items():
        if key == "rejected":
            continue
        before = prior.get(key, 0)
        merged[key] = round(max(float(before), float(value)), 3) if key in ("duration_s", "docker_minutes") else max(int(before), int(value))
    rejected = dict(prior.get("rejected") or {})
    for reason, count in (base.get("rejected") or {}).items():
        rejected[reason] = max(int(rejected.get(reason, 0)), int(count))
    if rejected:
        merged["rejected"] = {k: rejected[k] for k in sorted(rejected)}
    # keep the chain schema-consistent after taking maxima of independent counters
    kind = new.kind
    if kind == "exploit":
        merged["sink_reached"] = max(merged.get("sink_reached", 0), merged.get("oracle_verified", 0))
        merged["attempted"] = max(merged["attempted"], merged["sink_reached"])
        merged["accelerated"] = min(merged.get("accelerated", 0), merged.get("oracle_verified", 0))
    elif kind == "fix":
        merged["fix_materialized"] = max(merged.get("fix_materialized", 0), merged.get("fix_proven", 0))
        merged["attempted"] = max(merged["attempted"], merged["fix_materialized"])
    else:
        merged["matched"] = max(merged["matched"], merged.get("detected", 0))
    merged["attempted"] = max(merged["attempted"], merged["timed_out"])
    return merged
