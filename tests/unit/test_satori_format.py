"""The JSON v2 report's ``findings`` (``pyspector.satori_format``): the shape Satori's verification-aware parser
reads, so a verified finding reaches Satori with its proof, its reproduction and its proven fix."""
from __future__ import annotations

import json

from pyspector.satori_format import jsspector_findings

VERIFIED = {
    "rule_id": "PY-SQLI-001", "cwe": "CWE-89", "description": "SQL injection: a query is built from user input.",
    "file_path": "app.py", "line_number": 12, "code": "cur.execute('SELECT * FROM t WHERE n = ' + name)",
    "severity": "Critical", "remediation": "Use bound parameters.", "family": "sql-injection",
    "fingerprint": "fp-1", "finding_id": "id-1",
    "source": {"expression": "request.args['name']", "kind": "http-query"},
    "sink": {"call": "cursor.execute", "function": "search", "argument": {"index": 0},
             "location": {"file": "app.py", "line": 12}},
    "entry": {"framework": "flask", "route": {"path": "/search", "methods": ["GET"]}},
    "exploitation": {"outcome": "verified", "tried": 3, "how": "the injected predicate returned every row",
                     "runtime": "docker", "framework": "flask",
                     "controls": [{"name": "benign", "kind": "legitimate", "passed": True}]},
    "poc": {"command": "curl 'http://127.0.0.1:8000/search?name=x%27%20OR%20%271%27=%271'",
            "evidence": "the injected predicate returned every row", "output_safety": "sink-bound-transcript"},
    "fix": {"outcome": "proven", "strategy": "parameterize-query", "file": "app.py", "benign_status": 200,
            "diff": "--- a/app.py\n+++ b/app.py\n@@ -12 +12 @@\n-x\n+y\n",
            "validation": {"steps": [{"name": "reproduce-original", "passed": True},
                                     {"name": "exploit-blocked", "passed": True},
                                     {"name": "restore-and-reproduce", "passed": True}]}},
}


def test_a_verified_finding_carries_its_proof_reproduction_and_fix():
    (f,) = jsspector_findings({"issues": [VERIFIED]})
    assert f["title"] == "PySpector · SQL injection in GET /search"
    assert f["class"] == "PY-SQLI-001" and f["severity"] == "critical" and f["cwe"] == "CWE-89"
    assert f["sink"] == {"file": "app.py", "line": 12} and f["resource"] == "app.py:12"
    assert f["source"] == {"expr": "request.args['name']"} and f["function"] == "search"
    assert f["entry"] == "GET /search" and f["fingerprint"] == "fp-1"
    assert f["exploitation"] == {"outcome": "verified", "how": VERIFIED["exploitation"]["how"], "tried": 3}
    assert f["poc"]["command"].startswith("curl ") and f["poc"]["output_safety"] == "sink-bound-transcript"
    assert f["fix"]["outcome"] == "proven" and f["fix"]["diff"] == VERIFIED["fix"]["diff"]
    assert "validation" not in f["fix"]
    # the description tells a maintainer how it was built, confirmed and fixed
    text = f["description"]
    assert text.startswith(VERIFIED["description"]) and "## Verified by PySpector" in text
    assert "curl 'http://127.0.0.1:8000/search" in text and "## Proven fix" in text and "```diff" in text
    assert "restoring the original code brought the exploit back" in text
    assert "inside the sandbox" not in text
    sandboxed = dict(VERIFIED, poc=dict(VERIFIED["poc"], command="curl 'http://app:8000/search?name=x'"))
    assert "`app` is the application's address inside the sandbox" in jsspector_findings(
        {"issues": [sandboxed]})[0]["description"]


def test_unverified_outcomes_map_to_the_parser_scale_and_static_findings_have_no_verdict():
    def one(outcome, **extra):
        issue = dict(VERIFIED, exploitation=dict({"outcome": outcome, "tried": 2}, **extra))
        issue.pop("poc")
        return jsspector_findings({"issues": [issue]})[0]

    assert one("not-reproduced")["exploitation"] == {"outcome": "not-reproduced", "tried": 2}
    assert one("inconclusive", reason="timeout")["exploitation"]["outcome"] == "skipped"
    assert one("skipped")["exploitation"] == {"outcome": "skipped", "tried": 2, "reason": "skipped"}
    static = one("static-only")
    assert "exploitation" not in static and "poc" not in static and "Verified by" not in static["description"]


def test_a_plain_static_issue_is_located_by_its_v1_fields_and_unlocated_issues_are_dropped():
    plain = {"rule_id": "PY-X", "description": "Use of eval. Avoid it.", "file_path": "m.py", "line_number": 3,
             "severity": "High", "code": "eval(x)"}
    (f,) = jsspector_findings({"issues": [plain, {"rule_id": "PY-Y", "description": "d"}]})
    assert f["title"] == "PySpector · Use of eval in m.py:3"
    assert f["sink"] == {"file": "m.py", "line": 3} and f["affected"] == "```python\neval(x)\n```"
    assert "exploitation" not in f and "fix" not in f
    json.dumps(f)


def test_the_v2_report_carries_findings_beside_issues(tmp_path):
    from pyspector.reporting import Reporter

    class Issue:
        rule_id, cwe, description, file_path, line_number = "PY-X", None, "Use of eval.", "m.py", 3
        code, severity, remediation = "eval(x)", "Severity.HIGH", None

    v1 = json.loads(Reporter([Issue()], "json").to_json())
    assert "findings" not in v1
    v2 = json.loads(Reporter([Issue()], "json", scan_root=str(tmp_path), meta={"verified": False}).to_json())
    assert v2["issues"] and v2["findings"][0]["class"] == "PY-X" and v2["findings"][0]["severity"] == "high"
