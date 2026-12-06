"""Verification sandboxes: where untrusted repository code is allowed to run.

``select_sandbox(runtime)`` is the single decision point for the isolation boundary (architecture
invariant 5):

* ``'docker'``  - Docker sandbox; ``StartError('docker-unavailable')`` when no daemon answers.
* ``'local'``   - host processes; only inside a disposable environment
  (:func:`require_disposable`), otherwise ``StartError('not-disposable')``.
* ``'auto'``    - Docker when the daemon is reachable, else local *only* when disposable, else
  ``StartError('docker-unavailable')`` (the message explains both ways out).

Importing this package has no side effects (no Docker calls).  Python 3.9 compatible.
"""
from __future__ import annotations

from typing import Any

from pyspector.verify.sandbox import base as _base
from pyspector.verify.sandbox.base import (
    HttpResult,
    LaunchSpec,
    PreparedApp,
    RunningApp,
    Sandbox,
    StartError,
    require_disposable,
)
from pyspector.verify.sandbox.copytree import CopyManifest, safe_copy_project
from pyspector.verify.sandbox.docker import DockerSandbox, cleanup_stale
from pyspector.verify.sandbox.local import sweep_stale_workdirs
from pyspector.verify.sandbox.limits import ResourceLimits
from pyspector.verify.sandbox.local import LocalSandbox
from pyspector.verify.sandbox.network import docker_available

__all__ = [
    "CopyManifest",
    "DockerSandbox",
    "HttpResult",
    "LaunchSpec",
    "LocalSandbox",
    "PreparedApp",
    "ResourceLimits",
    "RunningApp",
    "Sandbox",
    "StartError",
    "cleanup_stale",
    "sweep_stale_workdirs",
    "docker_available",
    "require_disposable",
    "safe_copy_project",
    "select_sandbox",
]


_DOCKER_OPTIONS = ("cli", "work_root")
_LOCAL_OPTIONS = ("python", "install_deps", "allow_unsafe", "work_root", "install_env")


def select_sandbox(runtime: str = "auto", **options: Any) -> Sandbox:
    """Return the sandbox for ``runtime`` (``'docker'``, ``'local'`` or ``'auto'``).

    ``options`` are routed to the constructor that understands them (Docker: ``cli``/``work_root``;
    local: ``python``/``install_deps``/``allow_unsafe``/``work_root``/``install_env``).  Raises
    :class:`StartError` when the requested/available boundary is not usable; never silently falls
    back to an un-isolated runtime.
    """
    if runtime not in ("auto", "docker", "local"):
        raise ValueError("runtime must be 'auto', 'docker' or 'local', got %r" % (runtime,))
    unknown = set(options) - set(_DOCKER_OPTIONS) - set(_LOCAL_OPTIONS)
    if unknown:
        raise TypeError("unknown sandbox options: %s" % ", ".join(sorted(unknown)))
    local_opts = {k: v for k, v in options.items() if k in _LOCAL_OPTIONS}
    docker_opts = {k: v for k, v in options.items() if k in _DOCKER_OPTIONS}

    def local() -> Sandbox:
        if not (local_opts.get("allow_unsafe") or _base.require_disposable()):
            raise StartError("not-disposable", "the local runtime requires a disposable environment "
                                               "(PYSPECTOR_DISPOSABLE=1 or running inside a container)")
        return LocalSandbox(**local_opts)

    if runtime == "local":
        return local()
    docker = DockerSandbox(**docker_opts)
    if docker_available(docker.cli):
        return docker
    if runtime == "docker":
        raise StartError("docker-unavailable", "no Docker daemon is reachable")
    if _base.require_disposable():
        return local()
    raise StartError("docker-unavailable", "Docker is not available and this environment is not disposable; "
                                           "install/start Docker, or set PYSPECTOR_DISPOSABLE=1 in a throw-away VM")
