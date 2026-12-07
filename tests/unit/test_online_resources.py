from __future__ import annotations

import math
import threading
import time

import pytest

from pyspector.online import resources as rs


def host(cpus=8, mem=32.0):
    return rs.HostInfo(cpus=cpus, memory_gib=mem, memory_available_gib=mem / 2)


def test_parse_and_format_memory():
    assert rs.parse_memory("2g") == 2 * 1024 ** 3
    assert rs.parse_memory("512M") == 512 * 1024 ** 2
    assert rs.parse_memory("1.5GiB") == int(1.5 * 1024 ** 3)
    assert rs.parse_memory("1024") == 1024 and rs.parse_memory(4096) == 4096
    for bad in ("", "g", "-1g", "0", "2x", "two", "0m"):
        with pytest.raises(ValueError):
            rs.parse_memory(bad)
    assert rs.format_memory(2 * 1024 ** 3) == "2g" and rs.format_memory(512 * 1024 ** 2) == "512m"
    assert rs.format_memory(1000) == "1000b"


def test_auto_concurrency_math():
    lim = rs.DockerLimits(cpus=1.0, memory="2g")
    # cpu: floor(8*0.8/1)=6 ; mem: floor((32*0.8-1)/2)=12 -> 6
    assert rs.auto_concurrency(host(8, 32), lim, 0.8) == 6
    # memory-bound: floor((8*0.8-1)/2)=2
    assert rs.auto_concurrency(host(8, 8), lim, 0.8) == 2
    # cpu-bound with big jobs: floor(8*0.8/4)=1
    assert rs.auto_concurrency(host(8, 64), rs.DockerLimits(cpus=4), 0.8) == 1
    # never below 1, capped by max
    assert rs.auto_concurrency(host(1, 1), lim, 0.8) == 1
    assert rs.auto_concurrency(host(128, 512), lim, 1.0) == rs.DEFAULT_MAX_CONCURRENCY
    assert rs.auto_concurrency(host(128, 512), lim, 1.0, max_concurrency=3) == 3
    for bad in (0, -0.1, 1.5):
        with pytest.raises(ValueError):
            rs.auto_concurrency(host(), lim, bad)


def test_plan_defaults_override_and_notes():
    plan = rs.plan_resources(host(8, 32))
    assert plan.concurrency == plan.auto_concurrency == 6 and plan.limits.pids == 512
    assert plan.phase_timeouts["clone"] == 120 and plan.run_minutes is None
    over = rs.plan_resources(host(8, 32), concurrency=20)
    assert over.concurrency == 20 and over.auto_concurrency == 6 and any("exceeds" in n for n in over.notes)
    under = rs.plan_resources(host(8, 32), concurrency=2, utilization=0.5, phase_timeouts={"fix": 60})
    assert under.concurrency == 2 and not under.notes and under.phase_timeouts["fix"] == 60
    assert under.phase_timeouts["scan"] == 600  # untouched default
    d = plan.to_dict()
    assert d["concurrency"] == 6 and d["limits"]["memory"] == "2g"
    assert "concurrency: 6" in plan.render() and "--pids-limit 512" in plan.render()


def test_plan_validation():
    with pytest.raises(ValueError):
        rs.plan_resources(host(), concurrency=0)
    with pytest.raises(ValueError):
        rs.plan_resources(host(), run_minutes=0)
    with pytest.raises(ValueError):
        rs.plan_resources(host(), phase_timeouts={"fix": 0})
    with pytest.raises(ValueError):
        rs.plan_resources(host(), limits=rs.DockerLimits(cpus=0))
    with pytest.raises(ValueError):
        rs.plan_resources(host(), limits=rs.DockerLimits(pids=1))
    with pytest.raises(ValueError):
        rs.plan_resources(host(), limits=rs.DockerLimits(memory="nope"))


def test_drain_clamped_when_larger_than_run():
    plan = rs.plan_resources(host(), run_minutes=10, drain_minutes=15)
    assert plan.drain_minutes == 2.5 and any("drain" in n for n in plan.notes)
    plan = rs.plan_resources(host(), run_minutes=120)
    assert plan.drain_minutes == 15


def test_docker_limit_args():
    assert rs.DockerLimits(cpus=1.5, memory="3g", pids=256).to_args() == ["--cpus", "1.5", "--memory", "3g",
                                                                          "--pids-limit", "256"]


def test_detect_host_sane():
    h = rs.detect_host()
    assert h.cpus >= 1 and h.memory_gib > 0
    if h.memory_available_gib is not None:
        assert h.memory_available_gib <= h.memory_gib + 0.01


class FakeClock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def test_budget_bounded():
    clk = FakeClock()
    b = rs.Budget(600, drain_s=120, clock=clk)
    assert b.remaining() == 600 and not b.expired() and b.accepting_work()
    clk.t += 479
    assert b.remaining() == 121 and b.accepting_work()
    clk.t += 1
    assert b.remaining() == 120 and not b.accepting_work() and not b.expired()
    assert b.phase_timeout(900) == 120 and b.phase_timeout(60) == 60
    clk.t += 500
    assert b.remaining() == 0 and b.expired() and b.phase_timeout(900) == 1.0
    assert b.elapsed() == 980 and b.to_dict()["remaining_s"] == 0


def test_budget_unbounded_and_validation():
    clk = FakeClock()
    b = rs.Budget(None, clock=clk)
    clk.t += 10 ** 7
    assert math.isinf(b.remaining()) and not b.expired() and b.accepting_work()
    assert b.to_dict()["remaining_s"] is None and b.phase_timeout(77) == 77
    for kw in ({"total_s": 0}, {"total_s": -1}, {"total_s": 10, "drain_s": 11}, {"total_s": 10, "drain_s": -1}):
        with pytest.raises(ValueError):
            rs.Budget(kw.pop("total_s"), **kw)


def test_plan_budget_uses_minutes():
    clk = FakeClock()
    b = rs.plan_resources(host(), run_minutes=60, drain_minutes=10).budget(clk)
    assert b.total_s == 3600 and b.drain_s == 600
    assert rs.plan_resources(host()).budget(clk).total_s is None


def test_job_slots_limits_concurrency():
    slots = rs.JobSlots(2)
    assert slots.acquire(False) and slots.acquire(False) and not slots.acquire(False)
    assert slots.in_use == 2 and slots.free == 0
    slots.release()
    assert slots.free == 1
    slots.release()
    with pytest.raises(ValueError):
        slots.release()
    with pytest.raises(ValueError):
        rs.JobSlots(0)


def test_job_slots_context_manager_and_threads():
    slots = rs.JobSlots(3)
    peak, cur, lock = [0], [0], threading.Lock()

    def work():
        with slots.slot(timeout=10):
            with lock:
                cur[0] += 1
                peak[0] = max(peak[0], cur[0])
            time.sleep(0.02)
            with lock:
                cur[0] -= 1

    ts = [threading.Thread(target=work) for _ in range(12)]
    [t.start() for t in ts]
    [t.join(20) for t in ts]
    assert peak[0] <= 3 and slots.in_use == 0
    s1 = rs.JobSlots(1)
    s1.acquire()
    with pytest.raises(TimeoutError):
        with s1.slot(timeout=0.05):
            pass
    assert s1.in_use == 1  # failed acquisition did not leak a count
    try:
        with rs.JobSlots(1).slot():
            raise RuntimeError
    except RuntimeError:
        pass


def test_docker_runs_are_planned_on_the_docker_vm_capacity(monkeypatch):
    from pyspector.online import resources as R

    monkeypatch.setattr(R, "docker_capacity", lambda timeout=10.0: (4, 8 * R.GIB))
    host = R.detect_host(docker=True)
    assert host.cpus <= 4 and host.memory_gib <= 8.0
    monkeypatch.setattr(R, "docker_capacity", lambda timeout=10.0: None)       # Docker silent: the host as is
    assert R.detect_host(docker=True).memory_gib == R.detect_host().memory_gib


def test_job_slots_have_a_live_limit_that_never_interrupts_running_jobs():
    from pyspector.online import resources as rs

    slots = rs.JobSlots(3)
    assert slots.acquire(False) and slots.acquire(False)
    assert slots.set_limit(1) == 1 and slots.in_use == 2 and slots.free == 0
    assert not slots.acquire(False)                                  # two still run; the new limit waits
    slots.release()
    assert not slots.acquire(False)
    slots.release()
    assert slots.acquire(False) and not slots.acquire(False)
    assert slots.set_limit(99) == 3 and slots.set_limit(0) == 1 and slots.set_limit(None) == 3
    assert slots.acquire(True, 0.01) and slots.acquire(True, 0.01) and not slots.acquire(True, 0.01)
