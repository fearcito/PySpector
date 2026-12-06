"""v1 compatibility of the JSON report: existing consumers must keep working unchanged.

The pre-change ``Reporter.to_json`` is re-implemented here as the oracle; the v1 key subset of every issue and
the ``summary`` object of the new report must be identical, and a replica of Satori's ``parse_pyspector_output``
(``findingsParser/parsers/pyspector.py``) must return identical findings for the old and the new output.
"""
from __future__ import annotations

import json
from functools import cmp_to_key
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from pyspector.cli import _scan_to_issues
from pyspector.findings.enrich import v1_projection
from pyspector.reporting import Reporter
from test_report_v2_support import PROJECTS, V1_KEYS, schema_errors, write_files


def old_to_json(issues: list) -> str:
    """Verbatim copy of ``Reporter.to_json`` before the v2 change."""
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


# ---- replica of Satori's parser (parsers/pyspector.py + shared.py) -------------------------------------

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


_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _reject_constant(name: str) -> Any:
    raise ValueError("invalid JSON constant: %s" % name)


def satori_parse(stdout: Optional[str]) -> Optional[List[Dict[str, Any]]]:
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


BANNER = "\n  o__ __o   banner\nVersion: 0.2.2\nMade with <3\n\n💡 a joke without braces\n\n"


@pytest.fixture(scope="module")
def scanned(tmp_path_factory):
    base = tmp_path_factory.mktemp("compat")
    return {name: (write_files(base / name, files)) for name, files in PROJECTS.items()}


@pytest.mark.parametrize("name", sorted(PROJECTS))
def test_v1_subset_and_summary_identical_to_old_reporter(scanned, name):
    issues = _scan_to_issues(scanned[name], None, "LOW", False)
    old = json.loads(old_to_json(issues))
    new = json.loads(Reporter(issues, "json", scan_root=scanned[name]).to_json())
    assert new["summary"] == old["summary"] == {"issue_count": len(issues)}
    assert len(new["issues"]) == len(old["issues"])
    for new_issue, old_issue in zip(new["issues"], old["issues"]):
        projected = v1_projection(new_issue)
        assert projected == old_issue
        assert list(projected) == V1_KEYS                       # same keys in the same order
        assert list(new_issue)[: len(V1_KEYS)] == V1_KEYS       # v1 keys come first, v2 keys are appended
    # the issue order is untouched
    assert [(i["rule_id"], i["file_path"], i["line_number"]) for i in new["issues"]] == \
           [(i["rule_id"], i["file_path"], i["line_number"]) for i in old["issues"]]


def test_projects_actually_produce_findings(scanned):
    counts = {name: len(_scan_to_issues(scanned[name], None, "LOW", False)) for name in PROJECTS}
    assert counts["clean"] == 0
    assert counts["flask_cmd"] >= 2 and counts["mixed_static"] >= 3 and counts["two_files"] >= 2


@pytest.mark.parametrize("name", sorted(PROJECTS))
def test_satori_parser_replica_returns_identical_findings(scanned, name):
    issues = _scan_to_issues(scanned[name], None, "LOW", False)
    old_out = BANNER + old_to_json(issues)
    new_out = BANNER + Reporter(issues, "json", scan_root=scanned[name]).to_json()
    old_findings, new_findings = satori_parse(old_out), satori_parse(new_out)
    assert old_findings is not None and new_findings is not None
    assert new_findings == old_findings
    assert len(new_findings) == len(issues)


def test_new_report_is_one_json_document_after_the_banner(scanned):
    issues = _scan_to_issues(scanned["flask_cmd"], None, "LOW", False)
    out = Reporter(issues, "json", scan_root=scanned["flask_cmd"]).to_json()
    assert out.startswith("{")
    assert json.loads(out)["schema_version"] == 2
    # the banner never contains a brace, so the first "{" of the stream is the report
    assert (BANNER + out).find("{") == len(BANNER)


@pytest.mark.parametrize("name", sorted(PROJECTS))
def test_new_report_validates_against_report_v2_schema(scanned, name):
    issues = _scan_to_issues(scanned[name], None, "LOW", False)
    report = json.loads(Reporter(issues, "json", scan_root=scanned[name]).to_json())
    assert schema_errors(report) == []


def test_reporter_built_the_old_way_emits_exactly_the_old_output():
    issue = SimpleNamespace(rule_id="PY001", description="d", file_path="path/to/file.py", line_number=1,
                            code='eval("x")', severity="High", remediation="r", cwe="CWE-95")
    assert Reporter([issue], "json").to_json() == old_to_json([issue])           # byte for byte
    assert Reporter([], "json").to_json() == old_to_json([])
    assert Reporter([issue], "json").generate() == old_to_json([issue])


def test_reporter_with_context_for_plain_namespace_issues_is_v2_and_valid(tmp_path):
    issue = SimpleNamespace(rule_id="PY001", description="d", file_path="path/to/file.py", line_number=1,
                            code='eval("x")', severity="High", remediation="r", cwe="CWE-95")
    old = json.loads(old_to_json([issue]))
    new = json.loads(Reporter([issue], "json", scan_root=tmp_path).to_json())
    assert v1_projection(new["issues"][0]) == old["issues"][0]
    assert new["summary"] == old["summary"]
    assert schema_errors(new) == []


def test_issue_without_cwe_keeps_null_like_before(tmp_path):
    issue = SimpleNamespace(rule_id="PY001", description="d", file_path="f.py", line_number=1, code="eval(x)",
                            severity="Low", remediation="", cwe=None)
    old = json.loads(old_to_json([issue]))
    for reporter in (Reporter([issue], "json"), Reporter([issue], "json", scan_root=tmp_path)):
        new = json.loads(reporter.to_json())
        assert new["issues"][0]["cwe"] is None and v1_projection(new["issues"][0]) == old["issues"][0]


def test_unbuildable_descriptors_degrade_to_v1_keys(monkeypatch):
    import pyspector.findings.enrich as enrich

    def boom(*args, **kwargs):
        raise RuntimeError("enrichment broke")

    monkeypatch.setattr(enrich, "descriptors_from_issues", boom)
    issue = SimpleNamespace(rule_id="PY001", description="d", file_path="f.py", line_number=1, code="eval(x)",
                            severity="High", remediation="r", cwe="CWE-95")
    out = json.loads(Reporter([issue], "json", scan_root=".").to_json())
    assert list(out["issues"][0]) == V1_KEYS
    assert out["summary"] == {"issue_count": 1} and out["schema_version"] == 2


def test_sarif_html_console_are_unchanged_without_verification(scanned):
    issues = _scan_to_issues(scanned["flask_cmd"], None, "LOW", False)
    plain = Reporter(issues, "sarif")
    sarif = json.loads(plain.to_sarif())
    for result in sarif["runs"][0]["results"]:
        assert "properties" not in result
    # the optional kwargs without verification data do not alter SARIF/HTML/console either
    rich = Reporter(issues, "sarif", scan_root=scanned["flask_cmd"], descriptors=None)
    assert rich.to_sarif() == plain.to_sarif()
    assert Reporter(issues, "html", scan_root=scanned["flask_cmd"]).to_html() == Reporter(issues, "html").to_html()
    assert Reporter(issues, "console", scan_root=scanned["flask_cmd"]).to_console() == Reporter(issues, "console").to_console()
