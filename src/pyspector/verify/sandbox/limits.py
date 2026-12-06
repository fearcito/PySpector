"""Resource limits applied to a verification sandbox (plan section 2: isolated runtime).

Invariants: every value is positive; the Docker sandbox maps ``cpus``/``memory_mb``/``pids`` to
``--cpus``/``--memory``/``--pids-limit``; the local sandbox enforces only the timeouts and the copy
cap (it relies on the surrounding disposable environment for the rest).  Python 3.9 compatible.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict


@dataclass
class ResourceLimits:
    cpus: float = 1.0
    memory_mb: int = 1024
    pids: int = 256
    build_timeout_s: int = 600
    start_timeout_s: int = 90
    request_timeout_s: int = 20
    max_copy_mb: int = 200

    def __post_init__(self) -> None:
        for name in ("cpus", "memory_mb", "pids", "build_timeout_s", "start_timeout_s",
                     "request_timeout_s", "max_copy_mb"):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                raise ValueError("ResourceLimits.%s must be a positive number, got %r" % (name, value))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ResourceLimits":
        known = {k: data[k] for k in cls.__dataclass_fields__ if k in data}  # type: ignore[attr-defined]
        return cls(**known)
