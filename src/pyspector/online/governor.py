"""Live CPU, memory and disk monitoring that keeps the whole machine near a utilization target (as JSSpector).

The plan sizes the job pool once, from what one container *may* use (its ``--cpus`` and ``--memory`` caps); a
verification uses far less most of the time (a build burst, then mostly idle probing), so the planned pool
leaves the machine idle.  While the run works, :class:`Governor` samples the machine every few seconds and moves
the live job limit between a floor and a ceiling:

* **memory** first: at or above ``target + 7%`` (or under Linux memory pressure) a quarter of the slots are shed,
  because exhausting memory kills containers;
* **CPU** above ``target + 8%`` (averaged over two minutes) sheds one slot;
* **disk**: below ``min_free_gib`` free on the state directory's volume no slot is added and one is shed per
  cooldown (nothing is ever deleted: Docker resources other than PySpector's own are never touched);
* one slot is **added** only when CPU and memory both have headroom (``target - 10%``), every slot is busy, work
  is waiting and the previous change has had time to show in the samples.

What is measured: on Linux ``/proc/stat`` (CPU), ``/proc/meminfo`` and PSI (memory); on macOS ``top`` (CPU
usage) and, when containers run in the Docker Desktop VM, ``docker stats`` (memory used in the VM), since the
VM's memory is what containers exhaust.  A manual limit from the dashboard (``+``/``-``) turns the governor off
until ``a`` (auto) hands the limit back.

Python 3.9 compatible; stdlib only.
"""
from __future__ import annotations

import math
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from pyspector.online.resources import GIB, free_disk_gib

SAMPLE_INTERVAL_S = 5.0
CPU_WINDOW_S = 120.0
INCREASE_COOLDOWN_S = 150.0          # a new verification needs this long to reach its build burst
CPU_DECREASE_COOLDOWN_S = 60.0
MEMORY_DECREASE_COOLDOWN_S = 30.0
DISK_DECREASE_COOLDOWN_S = 60.0
CPU_HIGH_MARGIN = 0.08
CPU_LOW_MARGIN = 0.10
MEMORY_HIGH_MARGIN = 0.07
MEMORY_LOW_MARGIN = 0.10
MEMORY_PRESSURE_STOP = 10.0          # PSI "full avg10" percent: tasks stalled on memory
MEMORY_PRESSURE_MIN_USED = 0.5       # ... counted only with at least half the memory in use
VM_RESERVE_GIB = 1.0                 # the Docker VM's own kernel and daemons
DEFAULT_MIN_FREE_GIB = 10.0
MAX_GOVERNED_SLOTS = 64

_SIZE = re.compile(r"([0-9.]+)\s*([KMGT]?i?B)", re.I)
_SCALE = {"b": 1, "kb": 1e3, "kib": 1024, "mb": 1e6, "mib": 1024 ** 2, "gb": 1e9, "gib": GIB, "tb": 1e12,
          "tib": 1024 ** 4}


def _run(argv: List[str], timeout: float = 15.0) -> Optional[str]:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def parse_size_gib(text: str) -> float:
    match = _SIZE.search(text or "")
    if not match:
        return 0.0
    return float(match.group(1)) * _SCALE.get(match.group(2).lower(), 1) / GIB


def darwin_busy_fraction(sample_s: int = 1, run: Callable[..., Optional[str]] = _run) -> Optional[float]:
    """Fresh CPU use from macOS ``top`` (its second sample: the first is cumulative since boot)."""
    out = run(["top", "-l", "2", "-n", "0", "-s", str(max(1, int(sample_s)))], timeout=10.0 + 2 * sample_s)
    found = re.findall(r"CPU usage:.*?([0-9]+(?:\.[0-9]+)?)% idle", out or "")
    if not found:
        return None
    return 1.0 - min(100.0, max(0.0, float(found[-1]))) / 100.0


def proc_cpu_times(text: Optional[str]) -> Optional[Tuple[int, int]]:
    """``(total, idle)`` jiffies from ``/proc/stat``."""
    for line in (text or "").splitlines():
        if line.startswith("cpu "):
            values = [int(v) for v in line.split()[1:] if v.isdigit()]
            if len(values) >= 4:
                idle = values[3] + (values[4] if len(values) > 4 else 0)
                return sum(values), idle
    return None


def busy_between(before: Optional[Tuple[int, int]], after: Optional[Tuple[int, int]]) -> Optional[float]:
    if before is None or after is None:
        return None
    total, idle = after[0] - before[0], after[1] - before[1]
    if total <= 0:
        return None
    return min(1.0, max(0.0, 1.0 - idle / total))


def linux_memory(meminfo: Optional[str]) -> Optional[Tuple[float, float]]:
    """``(total, available)`` GiB from ``/proc/meminfo``."""
    info: Dict[str, int] = {}
    for line in (meminfo or "").splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            info[key] = int(parts[0]) * 1024
    if not info.get("MemTotal"):
        return None
    return info["MemTotal"] / GIB, info.get("MemAvailable", info.get("MemFree", 0)) / GIB


def psi(text: Optional[str], kind: str) -> Optional[float]:
    for line in (text or "").splitlines():
        if line.startswith(kind + " "):
            match = re.search(r"avg10=([0-9.]+)", line)
            return float(match.group(1)) if match else None
    return None


@dataclass
class Sample:
    t: float
    cpu_fraction: float                      # whole machine, 0..1
    mem_fraction: float                      # of the memory containers use (the Docker VM's when there is one)
    mem_used_gib: float
    mem_total_gib: float
    disk_free_gib: Optional[float]
    mem_pressure: Optional[float] = None
    limit: int = 0
    in_use: int = 0
    waiting: int = 0

    @property
    def saturated(self) -> bool:
        """Every slot is busy and work is waiting: more slots would help."""
        return self.limit > 0 and self.in_use >= self.limit and self.waiting > 0

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        for key in ("cpu_fraction", "mem_fraction", "mem_used_gib", "mem_total_gib", "disk_free_gib"):
            if isinstance(out.get(key), float):
                out[key] = round(out[key], 3)
        return out


class UsageReader:
    """Whole-machine CPU and memory use between calls (Linux ``/proc``; macOS ``top`` + the Docker VM)."""

    def __init__(self, *, docker_vm: bool, vm_memory_gib: float, platform: str = sys.platform,
                 run: Callable[..., Optional[str]] = _run, read: Callable[[str], Optional[str]] = _read) -> None:
        self.docker_vm = docker_vm
        self.vm_memory_gib = vm_memory_gib
        self.platform = platform
        self._run = run
        self._read = read
        self._last = proc_cpu_times(read("/proc/stat")) if platform.startswith("linux") else None
        self._last_cpu = 0.0

    def _vm_memory_used(self) -> Optional[float]:
        out = self._run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}"], timeout=20.0)
        if out is None:
            return None
        return sum(parse_size_gib(line.split("/")[0]) for line in out.splitlines() if line.strip()) + VM_RESERVE_GIB

    def read(self) -> Tuple[float, float, float, Optional[float]]:
        """``(cpu fraction, memory used GiB, memory total GiB, memory pressure)``."""
        pressure: Optional[float] = None
        if self.platform.startswith("linux"):
            current = proc_cpu_times(self._read("/proc/stat"))
            cpu = busy_between(self._last, current)
            self._last = current
            memory = linux_memory(self._read("/proc/meminfo"))
            pressure = psi(self._read("/proc/pressure/memory"), "full")
        else:
            cpu = darwin_busy_fraction(run=self._run) if self.platform == "darwin" else None
            memory = None
        if cpu is not None:
            self._last_cpu = cpu
        if self.docker_vm or memory is None:
            used = self._vm_memory_used()
            total = self.vm_memory_gib
            if used is None and memory is not None:
                total, available = memory
                used = total - available
            return self._last_cpu, used or 0.0, total, pressure
        total, available = memory
        return self._last_cpu, max(0.0, total - available), total, pressure


@dataclass
class GovernorState:
    limit: int
    floor: int
    ceiling: int
    last_increase: float = -math.inf
    last_decrease: float = -math.inf
    started: float = 0.0


def govern(state: GovernorState, window: List[Sample], *, target: float, now: float,
           min_free_gib: float = DEFAULT_MIN_FREE_GIB) -> Tuple[int, Optional[str]]:
    """The next job limit and why, from recent samples (see the module docstring)."""
    if not window:
        return state.limit, None
    latest = window[-1]
    recent = [s for s in window if s.t >= now - CPU_WINDOW_S] or [latest]
    cpu = sum(s.cpu_fraction for s in recent) / len(recent)
    memory = latest.mem_fraction
    history = now - window[0].t
    # PSI also counts stalls from page-cache reclaim under heavy disk I/O (clones, image builds) on a host with plenty
    # of free memory: pressure only counts when memory is actually filling up
    stalled = (latest.mem_pressure or 0.0) >= MEMORY_PRESSURE_STOP and memory >= MEMORY_PRESSURE_MIN_USED
    if ((memory >= target + MEMORY_HIGH_MARGIN or stalled) and state.limit > state.floor
            and now - state.last_decrease >= MEMORY_DECREASE_COOLDOWN_S):
        reason = "memory pressure" if stalled else "memory %.0f%%" % (memory * 100)
        return max(state.floor, state.limit - max(1, state.limit // 4)), reason
    disk_low = latest.disk_free_gib is not None and latest.disk_free_gib < min_free_gib
    if disk_low and state.limit > state.floor and now - state.last_decrease >= DISK_DECREASE_COOLDOWN_S:
        return state.limit - 1, "disk %.1f GiB free" % latest.disk_free_gib
    if (cpu >= target + CPU_HIGH_MARGIN and state.limit > state.floor and history >= CPU_DECREASE_COOLDOWN_S
            and now - state.last_decrease >= CPU_DECREASE_COOLDOWN_S):
        return state.limit - 1, "cpu %.0f%%" % (cpu * 100)
    if (not disk_low and not stalled and cpu <= target - CPU_LOW_MARGIN and memory <= target - MEMORY_LOW_MARGIN
            and latest.saturated and state.limit < state.ceiling and history >= CPU_WINDOW_S
            and now - max(state.last_increase, state.last_decrease) >= INCREASE_COOLDOWN_S):
        step = 1
        if cpu <= target - 0.3 and memory <= target - 0.3:
            # far below the target (a run that was held down by a passing burst): ramp a quarter of the way up
            step = max(1, (state.ceiling - state.limit) // 4)
        return min(state.ceiling, state.limit + step), "headroom: cpu %.0f%%, memory %.0f%%" % (cpu * 100,
                                                                                               memory * 100)
    return state.limit, None


class Governor(threading.Thread):
    """Samples the machine every ``interval`` seconds, applies :func:`govern` through ``apply(limit)`` while
    ``enabled()`` and reports every sample (and each decision) through ``report``."""

    def __init__(self, reader: UsageReader, *, floor: int, ceiling: int, initial: int, target: float,
                 disk_path: str, apply: Callable[[int], int], occupancy: Callable[[], Tuple[int, int, int]],
                 enabled: Callable[[], bool], report: Callable[[Dict[str, Any]], None],
                 stop: threading.Event, interval: float = SAMPLE_INTERVAL_S,
                 min_free_gib: float = DEFAULT_MIN_FREE_GIB, clock: Callable[[], float] = time.monotonic) -> None:
        super().__init__(name="online-governor", daemon=True)
        self.reader = reader
        self.state = GovernorState(limit=initial, floor=max(1, floor), ceiling=max(initial, ceiling))
        self.target = target
        self.disk_path = disk_path
        self.apply = apply
        self.occupancy = occupancy
        self.enabled = enabled
        self.report = report
        self.stop_event = stop
        self.interval = interval
        self.min_free_gib = min_free_gib
        self.clock = clock
        self.window: Deque[Sample] = deque()
        self.last: Optional[Sample] = None

    def sample(self) -> Sample:
        cpu, used, total, pressure = self.reader.read()
        limit, in_use, waiting = self.occupancy()
        return Sample(t=self.clock(), cpu_fraction=cpu, mem_fraction=(used / total) if total else 0.0,
                      mem_used_gib=used, mem_total_gib=total, disk_free_gib=free_disk_gib(self.disk_path),
                      mem_pressure=pressure, limit=limit, in_use=in_use, waiting=waiting)

    def step(self) -> Optional[Tuple[int, str]]:
        """One sample and, when governing, one decision; returns ``(limit, reason)`` when the limit changed."""
        sample = self.sample()
        self.last = sample
        self.window.append(sample)
        while self.window and self.window[0].t < sample.t - 2 * CPU_WINDOW_S:
            self.window.popleft()
        change: Optional[Tuple[int, str]] = None
        governed = self.enabled()
        if governed:
            self.state.limit = sample.limit or self.state.limit
            wanted, reason = govern(self.state, list(self.window), target=self.target, now=sample.t,
                                    min_free_gib=self.min_free_gib)
            if reason and wanted != self.state.limit:
                applied = self.apply(wanted)
                if applied > self.state.limit:
                    self.state.last_increase = sample.t
                elif applied < self.state.limit:
                    self.state.last_decrease = sample.t
                self.state.limit = applied
                change = (applied, reason)
        payload = sample.to_dict()
        payload.update(governed=governed, floor=self.state.floor, ceiling=self.state.ceiling,
                       target=self.target)
        if change is not None:
            payload.update(new_limit=change[0], reason=change[1])
        self.report(payload)
        return change

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.step()
            except Exception:  # noqa: BLE001 - monitoring must never stop the run
                pass
            self.stop_event.wait(self.interval)


def governed_ceiling(cpus: int, container_cpus: float, concurrency: int) -> int:
    """Most slots the governor may open: three per CPU (a job mostly waits - on clones, image pulls, the app and the
    oracle - so on the PGX 28 busy slots used 3% of 20 CPUs), never below the planned concurrency and never above
    :data:`MAX_GOVERNED_SLOTS`; the CPU, memory and disk guards still shed slots."""
    by_cpu = int(math.floor(max(1, cpus) * 3 / max(0.1, container_cpus)))
    return max(concurrency, min(MAX_GOVERNED_SLOTS, by_cpu))


__all__ = ["Governor", "GovernorState", "Sample", "UsageReader", "govern", "governed_ceiling", "parse_size_gib"]
