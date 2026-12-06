"""Shared helpers for the ``test_report_v2_*`` / ``test_cli_verify_*`` / ``test_pipeline_*`` tests
(no tests of its own; pytest imports ``tests/unit`` flat, siblings do ``from test_report_v2_support import ...``)."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any, Dict, List

import jsonschema

from pyspector.findings.model import (
    ArgumentInfo,
    EntryContext,
    FindingDescriptor,
    InputSpec,
    Location,
    RouteContext,
    SinkInfo,
    SourceInfo,
)
from pyspector.verify.models import (
    AttemptRecord,
    ControlResult,
    ControlSpec,
    ExploitPlan,
    OracleEvidence,
    OracleSpec,
    ProbeObservation,
    RequestSpec,
    Reproduction,
    SinkTarget,
    VerificationResult,
)

SCHEMA_DIR = Path(__file__).resolve().parent.parent.parent / "src" / "pyspector" / "schemas"
REPORT_SCHEMA: Dict[str, Any] = json.loads((SCHEMA_DIR / "report-v2.schema.json").read_text(encoding="utf-8"))
REPORT_VALIDATOR = jsonschema.Draft202012Validator(REPORT_SCHEMA)

V1_KEYS = ["rule_id", "cwe", "description", "file_path", "line_number", "code", "severity", "remediation"]


def schema_errors(report: Dict[str, Any]) -> List[str]:
    return ["%s: %s" % ("/".join(str(p) for p in e.absolute_path), e.message) for e in REPORT_VALIDATOR.iter_errors(report)]


def dedent(src: str) -> str:
    return textwrap.dedent(src).lstrip("\n")


def write_files(root: Path, files: Dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dedent(content), encoding="utf-8")
    return root


# Small projects that trigger different rules (AST, taint, pattern/regex) of the real engine.
PROJECTS: Dict[str, Dict[str, str]] = {
    "flask_cmd": {
        "app.py": """
            import os
            from flask import Flask, request

            app = Flask(__name__)


            @app.route("/ping")
            def ping():
                host = request.args.get("host", "localhost")
                os.system("ping -c 1 " + host)
                return "ok"


            if __name__ == "__main__":
                app.run(debug=True)
        """,
        "requirements.txt": "flask\n",
    },
    "mixed_static": {
        "util.py": """
            import pickle
            import hashlib

            API_KEY = "AKIAABCDEFGHIJKLMNOP"


            def load(blob):
                return pickle.loads(blob)


            def digest(data):
                return hashlib.md5(data).hexdigest()


            def run(expr):
                return eval(expr)
        """,
    },
    "two_files": {
        "a.py": """
            import subprocess


            def go(cmd):
                subprocess.call(cmd, shell=True)
        """,
        "pkg/b.py": """
            import yaml


            def parse(text):
                return yaml.load(text)
        """,
    },
    "clean": {
        "ok.py": """
            def add(a, b):
                return a + b
        """,
    },
}


# --------------------------------------------------------------------------------------------
# descriptor / result builders (no scanner involved)
# --------------------------------------------------------------------------------------------

def make_descriptor(finding_id: str = "pys1-0123456789abcdef", *, classification: str = "causal",
                    family: str = "command-injection", file: str = "app.py", line: int = 12,
                    framework: str = "flask", source_kind: str = "http-query", verifier: str = "command"
                    ) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id=finding_id, fingerprint="f" * 40, rule_id="PY103", family=family, sink_family="os-system",
        classification=classification,
        classification_reason=None if classification == "causal" else "documented reason for %s" % classification,
        verifier=verifier if classification == "causal" else None, severity="High", cwe="CWE-78",
        description="Use of os.system is a command injection risk.", file_path=file, line_number=line,
        code='os.system("ping -c 1 " + host)', flow_shape="concat", request_encoding="query",
        sink=SinkInfo(call="os.system", location=Location(file=file, line=line, col=4),
                      argument=ArgumentInfo(index=0, expression='"ping -c 1 " + host')),
        source=SourceInfo(expression="request.args.get('host')", kind=source_kind, name="host"),
        required_inputs=[InputSpec(name="host", location="query", role="tainted", required=False)],
        entry=EntryContext(framework=framework, route=RouteContext(path="/ping", methods=["GET"], handler="ping")),
    )


def make_plan(finding_id: str, *, file: str = "app.py", line: int = 12) -> ExploitPlan:
    return ExploitPlan(
        plan_id="plan-1", finding_id=finding_id, family="command-injection", verifier="command", framework="flask",
        sink=SinkTarget(sink_id=finding_id, file=file, line=line, call="os.system"),
        request=RequestSpec(method="GET", path="/ping", query={"host": ["x; echo CANARY"]}),
        controls=[ControlSpec("negative", "negative", RequestSpec(path="/ping", query={"host": ["localhost"]})),
                  ControlSpec("legitimate", "legitimate", RequestSpec(path="/ping", query={"host": ["127.0.0.1"]}))],
        oracle=OracleSpec(kind="canary-file", params={"marker_path": "/tmp/canary", "tokens": ["tok"]}),
    )


def verified_result(finding_id: str, *, complete: bool = True, runtime: str = "local") -> VerificationResult:
    """A ``verified`` result; with ``complete=False`` the causal proof is missing (no negative control)."""
    plan = make_plan(finding_id)
    controls = [ControlResult(name="negative", kind="negative", passed=True, effect_observed=False, status=200),
                ControlResult(name="legitimate", kind="legitimate", passed=True, status=200)]
    if not complete:
        controls = controls[1:]
    return VerificationResult(
        finding_id=finding_id, outcome="verified", verifier="command", framework="flask", runtime=runtime,
        plan=plan, attempts=[AttemptRecord(strategy="native", effect_observed=True, sink_observed=True)],
        controls=controls,
        sink_observation=ProbeObservation(sink_id=finding_id, file="app.py", line=12, call="os.system",
                                          matched_planned_sink=True, carries_canary=True),
        oracle=OracleEvidence(kind="canary-file", observed=True, detail="marker found"),
        reproduction=Reproduction(requests=[plan.request], curl=[plan.request.curl("http://127.0.0.1:5000")],
                                  environment={"runtime": runtime}),
    )
