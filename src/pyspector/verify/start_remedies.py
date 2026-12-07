"""Generic remedies for an application that fails to build or start in the sandbox.

The engine already retries ``No module named 'x'`` with x's curated distribution
(:func:`pyspector.verify.adapters.depinfer.dist_for_missing_module`).  These are the other failures seen on real
repositories that a changed :class:`~pyspector.verify.sandbox.base.LaunchSpec` fixes, each tried at most once:

* **read-only directory** - the app creates or writes a directory under the project at startup
  (``Read-only file system: '/app/blobs'``): the directory becomes writable (an empty tmpfs when the project has no
  files there, a seeded copy when it has);
* **build tools** - a dependency builds a C extension from source and the slim image has no compiler
  (``Failed to build installable wheels``, ``command 'gcc' failed``, ``Python.h: No such file``): the image installs
  ``build-essential`` (a fixed allowlist, never repository data) before the dependencies;
* **package index hiccup** - pip saw no versions at all for a package (``from versions: none``) or the connection to
  the index broke: the same build is retried once (a real missing package fails again the same way).

Nothing here executes repository data: the remedies only change the launch specification, and every proof still
runs unchanged.  Python 3.9 compatible.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import replace
from pathlib import Path
from typing import Optional, Tuple

from pyspector.verify.sandbox.base import LaunchSpec, safe_relative

#: The only system packages a remedy may add (Debian names, installed with apt at image build time).
BUILD_TOOLS = ("build-essential",)

_READ_ONLY = re.compile(r"Read-only file system: '/app/([^'\n]+)'")
_BUILD_TOOLS = re.compile(
    r"Failed to build installable wheels|Failed building wheel for|command '(?:[\w./-]*/)?(?:gcc|cc|g\+\+|c\+\+)' "
    r"failed|(?:gcc|cc|g\+\+): (?:not found|No such file)|unable to execute '(?:gcc|cc)'|Python\.h: No such file|"
    r"error: command '[^']*(?:gcc|cc)' failed|You need a C compiler|Microsoft Visual C\+\+ .* is required")
_INDEX_HICCUP = re.compile(
    r"\(from versions: none\)|ReadTimeoutError|ConnectTimeoutError|Connection reset by peer|"
    r"Temporary failure in name resolution|Max retries exceeded with url|IncompleteRead")


def _writable_rel(path: str, root: Optional[Path], workdir: str) -> Optional[Tuple[str, bool]]:
    """``(relative directory, populated)`` for an absolute ``/app/...`` path the app could not write, or ``None``."""
    rel = posixpath.normpath(path.strip().rstrip("/"))
    if not rel or rel.startswith("..") or rel == ".":
        return None
    last = rel.rsplit("/", 1)[-1]
    if "." in last.strip(".") and "/" in rel:          # a file (``data/app.db``): its directory
        rel = rel.rsplit("/", 1)[0]
    elif "." in last.strip("."):                       # a file directly in the project: the project directory
        rel = safe_relative(workdir)
    try:
        rel = safe_relative(rel)
    except ValueError:
        return None
    if root is None:
        return rel, False
    target = (Path(root) / rel) if rel != "." else Path(root)
    populated = target.is_dir() and any(target.iterdir())
    return rel, populated


def remedy(launch: LaunchSpec, detail: str, *, root: Optional[Path] = None, index_retried: bool = False
           ) -> Optional[Tuple[LaunchSpec, str, str]]:
    """``(new launch, kind, note)`` for the first remedy ``detail`` calls for, or ``None``.  ``kind`` is
    ``writable-dir``, ``build-tools`` or ``index-retry``; ``index_retried`` says the one index retry was used."""
    text = detail or ""
    for path in reversed(_READ_ONLY.findall(text)):
        found = _writable_rel(path, root, launch.workdir)
        if found is None:
            continue
        rel, populated = found
        if rel in launch.writable_dirs or rel in launch.seeded_dirs or "." in launch.seeded_dirs:
            continue
        if populated or rel == ".":
            new = replace(launch, seeded_dirs=list(launch.seeded_dirs) + [rel])
        else:
            new = replace(launch, writable_dirs=list(launch.writable_dirs) + [rel])
        return new, "writable-dir", "start: the app writes %s at startup; made it writable" % (rel or ".")
    if _BUILD_TOOLS.search(text) and not set(BUILD_TOOLS) <= set(launch.system_packages):
        new = replace(launch, system_packages=list(launch.system_packages) + [
            p for p in BUILD_TOOLS if p not in launch.system_packages])
        return new, "build-tools", "deps: a dependency compiles from source; installed %s" % ", ".join(BUILD_TOOLS)
    if not index_retried and _INDEX_HICCUP.search(text):
        return replace(launch), "index-retry", "deps: the package index did not answer; retried the build once"
    return None


__all__ = ["BUILD_TOOLS", "remedy"]
