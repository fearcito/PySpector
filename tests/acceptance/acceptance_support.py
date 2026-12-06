"""Shared helpers of the PLAN acceptance suite (no tests of their own).

Everything here is deliberately small and explicit: the acceptance tests must read as a specification, so the
heavy lifting (running the real CLI, copying fixtures out of ``tests/fixtures``, replaying a published diff) lives
here and the assertions live in ``test_plan_acceptance.py``.

Conventions
    * fixtures are copied to a directory whose name is not excluded by the scanner (never ``test_*`` and never below
      ``tests/fixtures``);
    * the local sandbox is used with ``PYSPECTOR_DISPOSABLE=1`` (set by ``conftest.py``); nothing leaves loopback;
    * ``ping`` of the Flask fixtures is swapped for ``echo`` (present in every sandbox image).

Python 3.9 compatible.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import jsonschema
from click.testing import CliRunner

from pyspector.cli import cli

REPO = Path(__file__).resolve().parent.parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "apps"
SCHEMA_DIR = REPO / "src" / "pyspector" / "schemas"
REPORT_SCHEMA: Dict[str, Any] = json.loads((SCHEMA_DIR / "report-v2.schema.json").read_text(encoding="utf-8"))
GIT_ID = ["-c", "user.name=acceptance", "-c", "user.email=acceptance@example.invalid", "-c", "commit.gpgsign=false"]

#: The test files that existed on ``main`` when ``satori-online`` was created (upstream PySpector's own suite).
#: ``git ls-tree`` of an arbitrary commit is not reliable, so the list is pinned here and verified to exist.
UPSTREAM_TEST_FILES = [
    "ast_cache_test.py", "reporting_test.py", "test_a_sink_rules.py", "test_ai_rules.py", "test_config.py",
    "test_false_positive_reductions.py", "test_frontend_parallel.py", "test_get_asts.py", "test_group_a_rules.py",
    "test_missing_rules.py", "test_semantic_provenance.py", "test_symlink_containment.py",
    "test_taint_engine_extension.py",
]


# --------------------------------------------------------------------------------------------
# files
# --------------------------------------------------------------------------------------------

def tree_digest(root: Path) -> Dict[str, str]:
    """sha256 of every project file (the scanner's own AST cache and bytecode are not project content)."""
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts and ".pyspector_cache" not in p.parts
            and ".git" not in p.parts}


def copy_fixture(framework: str, name: str, dest: Path, *, command_swap: bool = True) -> Path:
    """Copy ``tests/fixtures/apps/<framework>/<name>`` to ``dest``; ``ping`` becomes ``echo`` when asked."""
    shutil.copytree(FIXTURES / framework / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    if command_swap:
        for path in dest.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            swapped = text.replace('"ping -c 1 "', '"echo "').replace('["ping", "-c", "1", host]', '["echo", host]')
            if swapped != text:
                path.write_text(swapped, encoding="utf-8")
    return dest


def apply_diff(diff: str, tree: Path, workdir: Path) -> None:
    """``git apply --check`` and then ``git apply`` of ``diff`` inside ``tree`` (raises on failure)."""
    patch = workdir / ("fix-%s.diff" % hashlib.sha256(diff.encode("utf-8")).hexdigest()[:8])
    patch.write_text(diff, encoding="utf-8")
    for extra in (["--check"], []):
        subprocess.run(["git", "apply", *extra, str(patch)], cwd=str(tree), check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def git(cwd: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True)
    if check and proc.returncode:
        raise AssertionError("git %s failed: %s" % (" ".join(args), proc.stderr.strip()))
    return proc.stdout.strip()


# --------------------------------------------------------------------------------------------
# CLI / report
# --------------------------------------------------------------------------------------------

def schema_errors(report: Dict[str, Any]) -> List[str]:
    validator = jsonschema.Draft202012Validator(REPORT_SCHEMA)
    return ["%s: %s" % ("/".join(str(p) for p in e.absolute_path), e.message) for e in validator.iter_errors(report)]


def run_scan(root: Path, report_path: Path, *extra: str) -> Tuple[Any, Optional[Dict[str, Any]]]:
    """``pyspector scan ROOT -f json -o REPORT <extra>`` through the real click command, in process."""
    result = CliRunner().invoke(cli, ["scan", str(root), "-f", "json", "-o", str(report_path), *extra])
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else None
    return result, report


def issues_of(report: Dict[str, Any], rule_id: str) -> List[Dict[str, Any]]:
    return [i for i in report["issues"] if i["rule_id"] == rule_id]


def verified_issues(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [i for i in report["issues"] if i.get("exploitation", {}).get("outcome") == "verified"]


# --------------------------------------------------------------------------------------------
# a probe against a project copy (exploit + legitimate request through the local sandbox)
# --------------------------------------------------------------------------------------------

class LocalProbe:
    """Starts a Flask command-injection project in the local sandbox and fires one exploit and one legitimate
    request at it (``/ping?host=...``).  ``marker`` is True when the injected command ran."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def run(self) -> Dict[str, Any]:
        from pyspector.verify.adapters.detect import detect_framework
        from pyspector.verify.models import RequestSpec
        from pyspector.verify.sandbox import LocalSandbox
        from pyspector.verify.sandbox.limits import ResourceLimits

        adapter, detection = detect_framework(self.root)
        launch = adapter.discover(self.root, detection).launch
        prepared = LocalSandbox(install_deps=False, allow_unsafe=True).prepare(
            self.root, launch, limits=ResourceLimits(start_timeout_s=30, request_timeout_s=10), run_id="accprobe")
        try:
            running = prepared.start()
            try:
                marker = running.canary_dir.rstrip("/") + "/acceptance-marker.txt"
                exploit = running.request(RequestSpec(
                    path="/ping", query={"host": ["localhost; echo pwned > %s" % marker]}, encoding="query"))
                legit = running.request(RequestSpec(path="/ping", query={"host": ["127.0.0.1"]}, encoding="query"))
                return {"exploit_status": exploit.status, "marker": running.file_exists(marker),
                        "legit_status": legit.status, "legit_body": legit.text()}
            finally:
                running.stop()
        finally:
            prepared.cleanup()


def flask_client_locations(root: Path, targets: List[str]) -> Dict[str, Optional[str]]:
    """``Location`` header of ``GET /go?next=<target>`` for every target, using Flask's test client in a fresh
    interpreter inside ``root`` (no server, no network)."""
    code = (
        "import json, sys\n"
        "sys.path.insert(0, '.')\n"
        "import app\n"
        "client = app.app.test_client()\n"
        "out = {}\n"
        "for t in json.loads(sys.argv[1]):\n"
        "    r = client.get('/go', query_string={'next': t})\n"
        "    out[t] = [r.status_code, r.headers.get('Location')]\n"
        "print(json.dumps(out))\n"
    )
    proc = subprocess.run([sys.executable, "-c", code, json.dumps(targets)], cwd=str(root), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True, timeout=60,
                          env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


# --------------------------------------------------------------------------------------------
# the pre-change reporter (oracle) and Satori's parser (replica)
# --------------------------------------------------------------------------------------------

def old_to_json(issues: list) -> str:
    """Verbatim copy of ``Reporter.to_json`` as it was before the JSON v2 change (git 5f831a1)."""
    report = {
        "summary": {"issue_count": len(issues)},
        "issues": [
            {
                "rule_id": issue.rule_id,
                "cwe": issue.cwe,
                "description": issue.description,
                "file_path": issue.file_path,
                "line_number": issue.line_number,
                "code": issue.code,
                "severity": str(issue.severity).split(".")[-1],
                "remediation": issue.remediation,
            }
            for issue in issues
        ],
    }
    return json.dumps(report, indent=2)


V1_KEYS = ["rule_id", "cwe", "description", "file_path", "line_number", "code", "severity", "remediation"]
_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _as_string(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


def _to_finding(issue: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(issue, dict):
        return None
    rule_id, file_path = issue.get("rule_id"), issue.get("file_path")
    line_number, description = issue.get("line_number"), issue.get("description")
    if not isinstance(rule_id, str) or not isinstance(file_path, str) or not _is_number(line_number) \
            or not isinstance(description, str):
        return None
    fields = {
        "ruleId": rule_id, "filePath": file_path, "lineNumber": line_number, "description": description,
        "code": _as_string(issue.get("code")), "severity": _as_string(issue.get("severity")),
        "cwe": _as_string(issue.get("cwe")), "remediation": _as_string(issue.get("remediation")),
    }
    return {k: v for k, v in fields.items() if v is not None}


def _reject_constant(name: str) -> Any:
    raise ValueError("invalid JSON constant: %s" % name)


def satori_parse(stdout: Optional[str]) -> Optional[List[Dict[str, Any]]]:
    """Replica of Satori's ``parse_pyspector_output`` (findingsParser/parsers/pyspector.py + shared.py): everything
    from the first ``{`` is one JSON document; ``issues`` is mapped to findings sorted by severity."""
    if not stdout:
        return None
    start = stdout.find("{")
    if start == -1:
        return None
    try:
        data = json.loads(stdout[start:], parse_constant=_reject_constant)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("issues"), list):
        return None
    findings = [f for f in map(_to_finding, data["issues"]) if f is not None]
    unknown = max([-1, *_RANK.values()]) + 1
    missing = unknown + 1

    def rank(sev: Any) -> int:
        return missing if sev is None else _RANK.get(sev, unknown)

    def compare(a: Dict[str, Any], b: Dict[str, Any]) -> int:
        return rank(a.get("severity")) - rank(b.get("severity"))

    findings.sort(key=cmp_to_key(compare))
    return findings
