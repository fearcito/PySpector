"""End to end: the real Rust extension on a tiny Flask handler -> descriptor -> JSON v2 fields.

Tolerates ``Issue.semantic_json`` being absent (the Rust core adds it separately): the assertions that
hold either way are strict, the semantic-only ones apply only when the attribute carries data.
"""
import ast
import json
import os
import tempfile
import warnings
from pathlib import Path

import jsonschema
import pytest

from pyspector.findings import enrich

SCHEMA_DIR = Path(enrich.__file__).resolve().parent.parent / "schemas"

HANDLER = '''from flask import Flask, request
import os

app = Flask(__name__)


@app.route("/ping")
def ping():
    os.system(request.args.get('host'))
    return "ok"
'''


def scan(code, relpath="app.py"):
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    with tempfile.TemporaryDirectory() as root:
        (Path(root) / relpath).write_text(code)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files = [{"file_path": relpath, "content": code, "ast_json": ast_json}]
        return root, list(run_scan(root, get_default_rules(), {"exclude": []}, files))


def test_real_scan_of_a_flask_handler_yields_a_valid_descriptor():
    root, issues = scan(HANDLER)
    pys = [i for i in issues if i.rule_id == "PY103"]
    assert len(pys) == 1
    issue = pys[0]
    assert issue.line_number == 9

    d = enrich.descriptor_from_issue(issue, root)
    assert d.rule_id == "PY103" and d.file_path == "app.py" and d.line_number == 9
    assert d.family == "command-injection" and d.sink_family == "os-system"
    assert d.sink.call == "os.system" and d.sink.argument.index == 0
    assert d.fingerprint == issue.get_fingerprint()
    assert d.finding_id.startswith("pys1-") and len(d.finding_id) == 21
    assert d.severity == "High" and d.cwe == "CWE-78"

    semantic = enrich.parse_semantic(getattr(issue, "semantic_json", None))
    if semantic and semantic.get("source"):
        # the Rust core provides structure: the finding becomes a causal command-injection candidate
        assert d.source is not None and d.source.kind.startswith("http-")
        assert d.classification in ("causal", "unsupported-framework")
    else:
        assert d.source is None and d.classification == "static-only"

    fields = enrich.report_fields(d)
    assert fields["finding_id"] == d.finding_id
    v2 = enrich.issue_v2_dict(issue, d)
    schema = json.loads((SCHEMA_DIR / "finding-v2.schema.json").read_text())
    jsonschema.validate(v2, schema, cls=jsonschema.validators.validator_for(schema))
    assert enrich.v1_projection(v2) == enrich.issue_v1_dict(issue)


def test_id_survives_blank_lines_inserted_above_the_handler():
    root, issues = scan(HANDLER)
    shifted_root, shifted = scan("\n\n\n# comment\n" + HANDLER)
    a = enrich.descriptors_from_issues([i for i in issues if i.rule_id == "PY103"], root)
    b = enrich.descriptors_from_issues([i for i in shifted if i.rule_id == "PY103"], shifted_root)
    assert len(a) == len(b) == 1
    assert a[0].line_number + 4 == b[0].line_number
    assert a[0].finding_id == b[0].finding_id
    assert a[0].fingerprint != b[0].fingerprint


def test_whole_scan_batch_has_unique_ids_and_valid_fields():
    code = HANDLER + '''

@app.route("/two")
def two():
    os.system(request.args.get('a'))
    os.system(request.args.get('a'))
    return "ok"
'''
    root, issues = scan(code)
    descriptors = enrich.descriptors_from_issues(issues, root)
    assert len(descriptors) == len(issues) >= 3
    ids = [d.finding_id for d in descriptors]
    assert len(set(ids)) == len(ids)
    schema = json.loads((SCHEMA_DIR / "finding-v2.schema.json").read_text())
    validator = jsonschema.validators.validator_for(schema)(schema)
    for issue, d in zip(issues, descriptors):
        assert list(validator.iter_errors(enrich.issue_v2_dict(issue, d))) == []
