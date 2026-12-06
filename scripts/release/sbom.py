"""CycloneDX 1.5 SBOM for the standalone binary.

Strategy: use ``cyclonedx-py environment`` (package ``cyclonedx-bom``) when it is importable and
produces valid output; otherwise fall back to a deterministic in-repo generator built from the
installed distributions' metadata plus ``Cargo.lock``.

Invariants of the in-repo generator: same inputs -> same bytes (components sorted by purl, the
serial number is a UUIDv5 of the content, the timestamp is ``SOURCE_DATE_EPOCH``); it never touches
the network; ``validate_sbom_shape`` raises ``ValueError`` for anything that is not a plausible
CycloneDX document, and every document written by this module has passed it.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import subprocess
import sys
import uuid
from importlib import metadata
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

SPEC_VERSION = "1.5"
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_NAMESPACE = uuid.UUID("5d0c1a2e-7a39-4c88-9a4f-2f3d6a1c0b11")


def normalize_name(name: str) -> str:
    """PEP 503 normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement_applies(req: str) -> bool:
    """False for requirements gated behind an ``extra == ...`` marker or a non-matching marker."""
    if ";" not in req:
        return True
    marker = req.split(";", 1)[1]
    if "extra" in marker:
        return False
    try:
        from packaging.markers import Marker  # type: ignore

        return bool(Marker(marker).evaluate())
    except Exception:
        return True


#: Direct runtime requirements of pyspector (setup.py install_requires); used as seeds when the
#: ``pyspector`` distribution itself is not installed (e.g. a plain ``.pth`` development install).
SEED_REQUIREMENTS = ("click", "toml", "requests", "sarif-om", "jinja2", "textual", "watchdog",
                     "libcst", "jsonschema")


def runtime_closure(root: str = "pyspector") -> List[metadata.Distribution]:
    """Installed distributions reachable from *root* through non-extra requirements, sorted by name."""
    seen: Dict[str, metadata.Distribution] = {}
    try:
        metadata.distribution(root)
        todo = [root]
    except metadata.PackageNotFoundError:
        todo = list(SEED_REQUIREMENTS)
    while todo:
        name = normalize_name(todo.pop())
        if name in seen:
            continue
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue
        seen[name] = dist
        for req in dist.requires or []:
            if not _requirement_applies(req):
                continue
            match = _REQ_NAME.match(req)
            if match:
                todo.append(match.group(1))
    return [seen[k] for k in sorted(seen)]


def _license_of(dist: metadata.Distribution) -> Optional[str]:
    meta = dist.metadata
    expression = meta.get("License-Expression")
    if expression:
        return str(expression).strip()
    for classifier in meta.get_all("Classifier") or []:
        if classifier.startswith("License :: OSI Approved :: "):
            return classifier.rsplit("::", 1)[1].strip()
    value = (meta.get("License") or "").strip()
    return value if value and "\n" not in value and len(value) < 80 else None


def pypi_component(dist: metadata.Distribution) -> Dict[str, Any]:
    """CycloneDX library component for an installed distribution."""
    name = normalize_name(dist.metadata["Name"] or "unknown")
    version = dist.version or "0"
    comp: Dict[str, Any] = {
        "type": "library",
        "bom-ref": "pkg:pypi/%s@%s" % (name, version),
        "name": name,
        "version": version,
        "purl": "pkg:pypi/%s@%s" % (name, version),
    }
    lic = _license_of(dist)
    if lic:
        comp["licenses"] = [{"license": {"name": lic}}]
    return comp


def cargo_components(cargo_lock: Optional[Path]) -> List[Dict[str, Any]]:
    """Components from ``Cargo.lock`` (registry crates only; the workspace crate itself is skipped)."""
    if cargo_lock is None or not Path(cargo_lock).is_file():
        return []
    text = Path(cargo_lock).read_text(encoding="utf-8")
    out: List[Dict[str, Any]] = []
    for block in re.split(r"\n\[\[package\]\]\n", "\n" + text):
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        version = re.search(r'^version = "([^"]+)"', block, re.M)
        source = re.search(r'^source = "([^"]+)"', block, re.M)
        if not (name and version and source):
            continue
        comp: Dict[str, Any] = {
            "type": "library",
            "bom-ref": "pkg:cargo/%s@%s" % (name.group(1), version.group(1)),
            "name": name.group(1),
            "version": version.group(1),
            "purl": "pkg:cargo/%s@%s" % (name.group(1), version.group(1)),
        }
        checksum = re.search(r'^checksum = "([0-9a-f]{64})"', block, re.M)
        if checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": checksum.group(1)}]
        out.append(comp)
    return out


def _timestamp(epoch: Optional[int]) -> str:
    if epoch is None:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    return _dt.datetime.fromtimestamp(epoch, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_inrepo_sbom(
    version: str,
    target: str,
    *,
    cargo_lock: Optional[Path] = None,
    distributions: Optional[Iterable[metadata.Distribution]] = None,
    epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Deterministic CycloneDX document describing the binary ``pyspector-<version>-<target>``."""
    dists = list(distributions) if distributions is not None else runtime_closure()
    comps: Dict[str, Dict[str, Any]] = {}
    for dist in dists:
        if normalize_name(dist.metadata["Name"] or "") == "pyspector":
            continue
        comp = pypi_component(dist)
        comps[comp["purl"]] = comp
    for comp in cargo_components(cargo_lock):
        comps.setdefault(comp["purl"], comp)
    components = [comps[k] for k in sorted(comps)]
    root_ref = "pkg:generic/pyspector@%s?target=%s" % (version, target)
    deps = [{"ref": root_ref, "dependsOn": [c["bom-ref"] for c in components]}]
    deps += [{"ref": c["bom-ref"], "dependsOn": []} for c in components]
    payload = json.dumps([root_ref, [c["bom-ref"] for c in components]], sort_keys=True)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:%s" % uuid.uuid5(_NAMESPACE, payload),
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(epoch),
            "tools": {"components": [{"type": "application", "name": "pyspector-release-sbom"}]},
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "pyspector",
                "version": version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": "pkg:generic/pyspector@%s" % version,
            },
        },
        "components": components,
        "dependencies": deps,
    }


def validate_sbom_shape(doc: Any) -> None:
    """Raise ``ValueError`` unless *doc* looks like a CycloneDX BOM with well-formed components."""
    if not isinstance(doc, dict):
        raise ValueError("SBOM is not a JSON object")
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError("bomFormat must be CycloneDX")
    if not isinstance(doc.get("specVersion"), str) or not re.match(r"^1\.\d+$", doc["specVersion"]):
        raise ValueError("specVersion must look like 1.x")
    serial = doc.get("serialNumber")
    if serial is not None and not re.match(r"^urn:uuid:[0-9a-fA-F-]{36}$", str(serial)):
        raise ValueError("serialNumber must be a urn:uuid")
    if not isinstance(doc.get("version", 1), int):
        raise ValueError("version must be an integer")
    components = doc.get("components")
    if not isinstance(components, list):
        raise ValueError("components must be a list")
    refs: Set[str] = set()
    for comp in components:
        if not isinstance(comp, dict) or not comp.get("name") or not comp.get("type"):
            raise ValueError("component without name/type: %r" % (comp,))
        ref = comp.get("bom-ref")
        if ref is not None:
            if ref in refs:
                raise ValueError("duplicate bom-ref %s" % ref)
            refs.add(ref)
    meta = doc.get("metadata")
    if meta is not None and not isinstance(meta, dict):
        raise ValueError("metadata must be an object")


def _cyclonedx_py(python: str, version: str, out: Path) -> Optional[Dict[str, Any]]:
    """Run cyclonedx-py against *python*'s environment; None if unavailable or unusable."""
    command = [python, "-m", "cyclonedx_py", "environment", "--of", "JSON", "--sv", SPEC_VERSION,
               "-o", str(out), python]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 0 and out.is_file():
        try:
            doc = json.loads(out.read_text(encoding="utf-8"))
            validate_sbom_shape(doc)
            return doc
        except (ValueError, OSError):
            return None
    return None


def write_sbom(
    path: Path,
    version: str,
    target: str,
    *,
    cargo_lock: Optional[Path] = None,
    python: Optional[str] = None,
    prefer_cyclonedx: bool = True,
    epoch: Optional[int] = None,
) -> str:
    """Write the SBOM to *path*; returns the generator used (``cyclonedx-py`` or ``in-repo``)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    generator = "in-repo"
    doc: Optional[Dict[str, Any]] = None
    if prefer_cyclonedx:
        doc = _cyclonedx_py(python or sys.executable, version, path)
        if doc is not None:
            generator = "cyclonedx-py"
    if doc is None:
        doc = build_inrepo_sbom(version, target, cargo_lock=cargo_lock, epoch=epoch)
        validate_sbom_shape(doc)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return generator
