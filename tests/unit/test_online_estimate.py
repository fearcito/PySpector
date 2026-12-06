from __future__ import annotations

import json
import math

import pytest

from pyspector.online import estimate as es


def hist(durs, docker=None):
    return [{"event": "repo.end", "duration_s": d * 60, **({"docker_s": docker * 60} if docker else {})} for d in durs]


def test_defaults_without_history():
    e = es.estimate({"concurrency": 4, "limit": 0}, {"remaining": 40}, [])
    assert e.source == "defaults" and e.repos == 40 and e.samples == 0
    # p50 = 40 * 8 / 4 = 80 ; p95 = (320 + 1.645*7*sqrt(40)) / 4
    assert e.est_minutes_p50 == 80.0
    assert e.est_minutes_p95 == pytest.approx((320 + 1.645 * 7 * math.sqrt(40)) / 4, abs=0.06)
    assert e.docker_minutes == pytest.approx(40 * 8 * 0.6, abs=0.06)
    assert any("defaults" in n for n in e.notes)


def test_history_used_when_enough_samples():
    e = es.estimate({"concurrency": 2}, {"remaining": 10}, hist([10, 10, 10, 10], docker=6))
    assert e.source == "history" and e.samples == 4 and e.per_repo_minutes_mean == 10.0
    assert e.est_minutes_p50 == 50.0 and e.est_minutes_p95 == 50.0  # zero variance
    assert e.docker_minutes == 60.0


def test_history_variance_widens_p95():
    e = es.estimate({"concurrency": 1}, {"remaining": 16}, hist([4, 8, 12]))
    assert e.est_minutes_p50 == 128.0 and e.est_minutes_p95 == pytest.approx(128 + 1.645 * 4 * 4, abs=0.06)


def test_too_few_samples_fall_back_and_garbage_ignored():
    junk = [{"event": "repo.end", "duration_s": -5}, {"event": "repo.end", "duration_s": "x"},
            {"event": "repo.end", "duration_s": True}, {"event": "repo.end", "duration_s": float("inf")},
            {"event": "repo.end", "duration_s": 100, "outcome": "skipped"}, "str", None]
    e = es.estimate({}, {"remaining": 3}, junk + hist([1, 1]))
    assert e.source == "defaults" and e.samples == 2


def test_repo_count_sources():
    assert es.estimate({"limit": 7}, {"remaining": 0}, []).repos == 7
    assert es.estimate({"limit": 7}, {"remaining": 3}, []).repos == 3
    assert es.estimate({"limit": 2}, {"remaining": 30}, []).repos == 2
    e = es.estimate({}, None, [])
    assert e.repos == es.DEFAULT_REPOS_WHEN_UNKNOWN and any("unknown" in n for n in e.notes)
    assert es.estimate({}, {"pending": 5}, []).repos == 5  # falls back to 'pending' when 'remaining' is absent


def test_concurrency_floor_and_single_job_lower_bound():
    e = es.estimate({"concurrency": 100}, {"remaining": 2}, [])
    assert e.est_minutes_p50 >= e.per_repo_minutes_mean  # cannot beat one job's duration
    assert es.estimate({"concurrency": 0}, {"remaining": 4}, []).concurrency == 1


def test_budget_fit():
    e = es.estimate({"concurrency": 2, "run_minutes": 60}, {"remaining": 20}, hist([10, 10, 10]))
    assert e.within_budget is False and e.repos_in_budget_p50 == 12
    e2 = es.estimate({"concurrency": 10, "run_minutes": 600}, {"remaining": 20}, hist([10, 10, 10]))
    assert e2.within_budget is True and e2.repos_in_budget_p50 == 20


def test_load_history_and_render(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text("\n".join([json.dumps({"event": "repo.end", "duration_s": 60}), "garbage", "",
                            json.dumps({"event": "other", "duration_s": 5}),
                            json.dumps({"event": "repo.end", "duration_s": 120, "outcome": "done"})]))
    h = es.load_history(p)
    assert [r["duration_s"] for r in h] == [60, 120]
    assert es.load_history(tmp_path / "missing.jsonl") == []
    text = es.estimate({"concurrency": 2, "run_minutes": 30}, {"remaining": 5}, h).render()
    assert "p50" in text and "p95" in text and "concurrency: 2" in text and "budget" in text


def test_quantile():
    assert es.quantile([5], 0.95) == 5
    assert es.quantile([1, 2, 3, 4, 5], 0.5) == 3
    assert es.quantile([1, 2], 0.5) == 1.5
    assert es.quantile([3, 1, 2], 1.0) == 3


def test_object_options():
    class O:
        concurrency = 3
        limit = 0
        run_minutes = None

    e = es.estimate(O(), {"remaining": 6}, [])
    assert e.concurrency == 3 and e.within_budget is None
    assert e.to_dict()["repos"] == 6
