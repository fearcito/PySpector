"""Run-time estimation for ``pyspector online --estimate``.

Inputs: an options object (attributes or mapping keys ``limit``, ``concurrency``, ``run_minutes``),
queue statistics (``RepoQueue.stats()``) and history (iterable of event dicts).  History records are
the ``repo.end`` events the controller writes to ``events.jsonl``::

    {"event": "repo.end", "duration_s": 312.4, "docker_s": 201.0, "outcome": "done"}

Invariants:
* With fewer than ``MIN_SAMPLES`` usable history records the documented defaults are used (and the
  estimate says so); otherwise per-repo mean/stddev/quantiles come from the data.
* Total time = work / concurrency, where work p50 = n * mean and work p95 = n * mean + 1.645 *
  sd * sqrt(n) (normal approximation of the sum); results are floats rounded to 0.1 minute.
* The estimate never mutates anything and never touches the network.
"""
from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional

MIN_SAMPLES = 3
Z95 = 1.645
#: Documented defaults (minutes per repository) used until history exists.
DEFAULT_REPO_MEAN_MIN = 8.0
DEFAULT_REPO_SD_MIN = 7.0
DEFAULT_DOCKER_FRACTION = 0.6
DEFAULT_REPOS_WHEN_UNKNOWN = 10
HISTORY_EVENT = "repo.end"


def _opt(options: Any, name: str, default: Any = None) -> Any:
    if options is None:
        return default
    if isinstance(options, Mapping):
        value = options.get(name, default)
    else:
        value = getattr(options, name, default)
    return default if value is None else value


@dataclass
class Estimate:
    repos: int
    concurrency: int
    est_minutes_p50: float
    est_minutes_p95: float
    docker_minutes: float
    per_repo_minutes_mean: float
    samples: int
    source: str  # "history" | "defaults"
    within_budget: Optional[bool] = None
    repos_in_budget_p50: Optional[int] = None
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def render(self) -> str:
        lines = [
            "repositories to process: %d" % self.repos,
            "concurrency: %d" % self.concurrency,
            "estimated wall-clock: p50 %.1f min, p95 %.1f min" % (self.est_minutes_p50, self.est_minutes_p95),
            "estimated Docker time: %.1f min (summed over jobs)" % self.docker_minutes,
            "per-repository mean: %.1f min (%s, %d samples)" % (self.per_repo_minutes_mean, self.source, self.samples),
        ]
        if self.within_budget is not None:
            lines.append("fits --run-minutes budget at p95: %s" % ("yes" if self.within_budget else "no"))
            if self.repos_in_budget_p50 is not None:
                lines.append("repositories expected within budget (p50): %d" % self.repos_in_budget_p50)
        lines.extend("note: " + n for n in self.notes)
        return "\n".join(lines)


def load_history(events_path: Any, *, max_records: int = 5000) -> List[Dict[str, Any]]:
    """Read ``repo.end`` records from an events.jsonl file (corrupt lines are ignored)."""
    out: List[Dict[str, Any]] = []
    p = Path(events_path)
    if not p.exists():
        return out
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("event") == HISTORY_EVENT:
                out.append(rec)
    return out[-max_records:]


def _usable(history: Optional[Iterable[Mapping[str, Any]]]) -> List[Mapping[str, Any]]:
    rows = []
    for rec in history or ():
        if not isinstance(rec, Mapping):
            continue
        d = rec.get("duration_s")
        if isinstance(d, (int, float)) and not isinstance(d, bool) and d > 0 and math.isfinite(d):
            if rec.get("outcome") in ("skipped",):
                continue
            rows.append(rec)
    return rows


def quantile(values: List[float], q: float) -> float:
    """Linear-interpolated quantile of a non-empty list."""
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    pos = q * (len(s) - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def estimate(options: Any, queue_stats: Optional[Mapping[str, int]] = None,
             history: Optional[Iterable[Mapping[str, Any]]] = None) -> Estimate:
    notes: List[str] = []
    concurrency = max(1, int(_opt(options, "concurrency", 1)))
    limit = int(_opt(options, "limit", 0) or 0)
    remaining = None
    if queue_stats is not None:
        remaining = int(queue_stats.get("remaining", queue_stats.get("pending", 0)))
    if remaining is not None and remaining > 0:
        repos = min(remaining, limit) if limit else remaining
    elif limit:
        repos = limit
        notes.append("queue is empty; using --limit as the repository count")
    else:
        repos = DEFAULT_REPOS_WHEN_UNKNOWN
        notes.append("repository count unknown (empty queue, no --limit); assuming %d" % repos)

    rows = _usable(history)
    if len(rows) >= MIN_SAMPLES:
        durs = [float(r["duration_s"]) / 60.0 for r in rows]
        mean = sum(durs) / len(durs)
        sd = math.sqrt(sum((d - mean) ** 2 for d in durs) / (len(durs) - 1))
        docker = [float(r["docker_s"]) / 60.0 for r in rows
                  if isinstance(r.get("docker_s"), (int, float)) and not isinstance(r.get("docker_s"), bool)]
        docker_mean = (sum(docker) / len(docker)) if docker else mean * DEFAULT_DOCKER_FRACTION
        source, samples = "history", len(rows)
        p95_single = quantile(durs, 0.95)
        notes.append("per-repository p95 from history: %.1f min" % p95_single)
    else:
        mean, sd = DEFAULT_REPO_MEAN_MIN, DEFAULT_REPO_SD_MIN
        docker_mean = mean * DEFAULT_DOCKER_FRACTION
        source, samples = "defaults", len(rows)
        notes.append("fewer than %d completed repositories in history; using documented defaults" % MIN_SAMPLES)

    work_p50 = repos * mean
    work_p95 = repos * mean + Z95 * sd * math.sqrt(repos)
    # A run cannot finish faster than its slowest single job, whatever the concurrency.
    p50 = max(work_p50 / concurrency, mean if repos else 0.0)
    p95 = max(work_p95 / concurrency, p50)
    est = Estimate(repos=repos, concurrency=concurrency, est_minutes_p50=round(p50, 1), est_minutes_p95=round(p95, 1),
                   docker_minutes=round(repos * docker_mean, 1), per_repo_minutes_mean=round(mean, 1),
                   samples=samples, source=source, notes=notes)
    run_minutes = _opt(options, "run_minutes", None)
    if run_minutes:
        est.within_budget = bool(p95 <= float(run_minutes))
        est.repos_in_budget_p50 = int(min(repos, math.floor(float(run_minutes) * concurrency / mean))) if mean else repos
    return est
