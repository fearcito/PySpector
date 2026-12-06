"""Deduplication must keep (or hand over) the semantic payload of the finding it keeps.

``run_analysis`` merges findings twice: by fingerprint (same rule/file/line/code reported by several
engines) and by (file, line, CWE) (rules describing one vulnerability).  The surviving issue keeps
its own identity, but when it has no taint evidence of its own it adopts the taint engine's payload
of the duplicate it absorbed, so verification never loses the source/trace to a dedup decision.
"""
from __future__ import annotations

import ast
import json
import tempfile
import warnings
from pathlib import Path
from typing import Any, Dict, List

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules

FLASK_HEAD = "import os, subprocess, jsonpickle\nfrom flask import Flask, request\napp = Flask(__name__)\n"


def _encode(src: str) -> str:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore")
        return json.dumps(ast.parse(src), cls=AstEncoder)


def scan_on_disk(src: str, extra_rules: str = "", root: str = "") -> List[Any]:
    """Scan like the real pipeline: absolute paths, the file present under the scan root, so the
    regex-pattern engine and the AST/taint engines all see (and may duplicate) the same finding."""
    if not root:
        with tempfile.TemporaryDirectory(prefix="pys_dd_") as tmp:
            return scan_on_disk(src, extra_rules, tmp)
    path = str(Path(root, "app_mod.py"))
    Path(path).write_text(src, encoding="utf-8")
    data = [{"file_path": path, "content": src, "ast_json": _encode(src)}]
    return list(run_scan(root, get_default_rules() + extra_rules, {"exclude": []}, data))


def payload(issue: Any) -> Dict[str, Any]:
    return json.loads(issue.semantic_json)


def test_pattern_and_taint_duplicates_collapse_and_keep_the_taint_payload() -> None:
    src = FLASK_HEAD + (
        "@app.route('/d')\ndef d():\n    blob = request.args.get('blob')\n    return jsonpickle.decode(blob)\n"
    )
    hits = [i for i in scan_on_disk(src) if i.rule_id == "DESER725"]
    assert len(hits) == 1, [(i.rule_id, i.line_number) for i in hits]
    d = payload(hits[0])
    # the regex pattern engine reports first; the survivor still carries the taint evidence
    assert d["kind"] == "taint"
    assert d["source"]["name"] == "blob" and d["source"]["kind"] == "http-query"
    assert d["sink"]["call"] == "jsonpickle.decode" and d["sink"]["arg_expression"] == "blob"
    assert [t["kind"] for t in d["trace"]] == ["source", "assign", "sink"]


def test_pattern_finding_without_taint_stays_a_pattern_payload() -> None:
    src = FLASK_HEAD + "def d(blob):\n    return jsonpickle.decode(blob)\n"
    hits = [i for i in scan_on_disk(src) if i.rule_id == "DESER725"]
    assert len(hits) == 1
    d = payload(hits[0])
    assert d["kind"] == "pattern" and d["source"] is None
    assert d["function"]["name"] == "d" and d["sink"]["call"] == "jsonpickle.decode"


def test_cwe_merge_keeps_the_taint_engines_payload_when_the_other_rule_wins() -> None:
    # A Critical AST rule outranks the taint rule PY103 (High) at the same line and CWE: it survives,
    # and adopts the payload (source, trace) of the issue it replaced.
    rule = (
        '\n[[rule]]\nid = "A_CRIT_SYSTEM"\ndescription = "os.system"\nseverity = "Critical"\ncwe = "CWE-78"\n'
        'ast_match = "Call(func.value.id=os, func.attr=system)"\n'
    )
    src = FLASK_HEAD + "@app.route('/p')\ndef p():\n    host = request.args.get('host')\n    os.system('ping ' + host)\n"
    at_line = [i for i in scan_on_disk(src, rule) if i.line_number == 7]
    assert [i.rule_id for i in at_line] == ["A_CRIT_SYSTEM"]
    d = payload(at_line[0])
    assert d["kind"] == "taint" and d["source"]["name"] == "host"
    assert d["framework"]["route"]["path"] == "/p"


def test_cwe_merge_when_the_taint_issue_wins_keeps_its_own_payload() -> None:
    src = FLASK_HEAD + "@app.route('/r', methods=['POST'])\ndef r():\n    cmd = request.form.get('cmd')\n    subprocess.run(cmd, shell=True)\n"
    at_line = [i for i in scan_on_disk(src) if i.line_number == 7]
    # PY102 (Critical, taint) outranks PY106 (High, AST) at the same line/CWE
    assert [i.rule_id for i in at_line] == ["PY102"]
    d = payload(at_line[0])
    assert d["kind"] == "taint" and d["source"]["name"] == "cmd" and d["source"]["kind"] == "http-form"


def test_merging_does_not_leak_a_taint_payload_into_unrelated_lines() -> None:
    rule = (
        '\n[[rule]]\nid = "A_CRIT_SYSTEM"\ndescription = "os.system"\nseverity = "Critical"\ncwe = "CWE-78"\n'
        'ast_match = "Call(func.value.id=os, func.attr=system)"\n'
    )
    src = FLASK_HEAD + (
        "@app.route('/p')\ndef p():\n    host = request.args.get('host')\n    os.system('ping ' + host)\n"
        "def untainted():\n    os.system('ls')\n"
    )
    issues = {i.line_number: i for i in scan_on_disk(src, rule) if i.rule_id == "A_CRIT_SYSTEM"}
    assert payload(issues[7])["kind"] == "taint"
    assert payload(issues[9])["kind"] == "ast" and payload(issues[9])["source"] is None


def test_issue_order_and_payloads_are_deterministic() -> None:
    src = FLASK_HEAD + (
        "@app.route('/p')\ndef p():\n    a = request.args.get('a')\n    os.system(a)\n    eval(a)\n"
        "    subprocess.run(a, shell=True)\n"
    )
    with tempfile.TemporaryDirectory(prefix="pys_dd_") as root:  # one root: paths appear in payloads
        runs = {tuple((i.rule_id, i.line_number, i.semantic_json) for i in scan_on_disk(src, "", root)) for _ in range(5)}
    assert len(runs) == 1
