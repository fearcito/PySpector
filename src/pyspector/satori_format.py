"""PySpector findings in the shape Satori's verification-aware parser reads (JSSpector's ``findings``).

Satori parses ``pyspector ... -f json`` with a parser that keeps only rule/file/line/severity of ``issues``: the
exploit proof, the reproduction and the proven fix never reach it, so a verified finding cannot be marked
exploitable nor turned into a private security advisory for the maintainers.  Satori's JSSpector parser does read
them: a top-level ``findings`` array whose entries carry ``title``/``class``/``description``/``sink``/
``severity``, an inline ``exploitation`` verdict with its ``poc`` (reproduction command + evidence) and a ``fix``
(unified diff + the outcome of proving it).  The JSON v2 report therefore also carries ``findings`` in exactly that
shape (``issues`` is unchanged for every existing consumer), and the Satori sync replays it under a command name
that selects that parser (``pyspector-jsspector-compat scan --json``).

Satori labels what that parser reads as ``jsspector`` (fixed in its parser); every text this module controls says
PySpector: the title of each finding and, for a verified one, a description that explains how the application was
built and run, how the exploit was confirmed and how the fix was proven.

Python 3.9 compatible.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

TOOL = "PySpector"

_TITLES = {
    "command-injection": "OS command injection", "code-injection": "Code injection", "ssti": "Server-side template "
    "injection", "deserialization": "Unsafe deserialization", "dynamic-import": "Dynamic import of attacker input",
    "sql-injection": "SQL injection", "orm-injection": "SQL injection through the ORM",
    "path-traversal": "Path traversal", "file-operation": "Attacker-controlled file operation",
    "symlink": "Attacker-controlled symlink", "cookie-file": "Attacker-controlled cookie file", "ssrf": "Server-side "
    "request forgery (SSRF)", "open-redirect": "Open redirect", "xss": "Cross-site scripting (XSS)",
    "log-injection": "Log injection", "dynamic-attribute": "Attacker-controlled attribute access",
    "unsafe-format": "Unsafe format string", "plaintext-password": "Plaintext password storage",
}
#: PySpector exploitation outcome -> the outcome Satori's parser understands.
_OUTCOMES = {"verified": "verified", "not-reproduced": "not-reproduced"}
_PROOF_STEPS = {
    "reproduce-original": "the exploit reproduced on the original code",
    "apply-codemod": "the change applied cleanly",
    "build-and-tests": "the project built and its tests ran",
    "exploit-blocked": "the same exploit no longer worked",
    "controls-preserved": "legitimate requests still behaved the same",
    "restore-and-reproduce": "restoring the original code brought the exploit back",
}


def _location(issue: Mapping[str, Any]) -> tuple:
    sink = issue.get("sink") if isinstance(issue.get("sink"), Mapping) else {}
    loc = sink.get("location") if isinstance(sink.get("location"), Mapping) else {}
    file = loc.get("file") or issue.get("file_path") or ""
    line = loc.get("line") or issue.get("line_number") or 0
    return str(file), int(line) if isinstance(line, int) else 0


def _entry(issue: Mapping[str, Any]) -> str:
    entry = issue.get("entry") if isinstance(issue.get("entry"), Mapping) else {}
    route = entry.get("route") if isinstance(entry.get("route"), Mapping) else {}
    path = route.get("path")
    if not path:
        return ""
    methods = [m for m in (route.get("methods") or []) if isinstance(m, str)]
    return "%s %s" % ("/".join(methods) or "ANY", path)


def _exploitation(issue: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    ex = issue.get("exploitation") if isinstance(issue.get("exploitation"), Mapping) else None
    if ex is None:
        return None
    outcome = str(ex.get("outcome") or "")
    if outcome in ("static-only", "not-attempted", "unsupported-framework"):
        return None
    out: Dict[str, Any] = {"outcome": _OUTCOMES.get(outcome, "skipped")}
    for key in ("how", "reason", "tried"):
        if ex.get(key) not in (None, ""):
            out[key] = ex[key]
    if out["outcome"] == "skipped" and "reason" not in out:
        out["reason"] = outcome
    return out


def _reproduction_text(issue: Mapping[str, Any]) -> str:
    """How the application was built and run, how the exploit was confirmed and the fix proven (verified only)."""
    ex = issue.get("exploitation") if isinstance(issue.get("exploitation"), Mapping) else {}
    if ex.get("outcome") != "verified":
        return ""
    lines = ["", "", "## Verified by %s" % TOOL, ""]
    runtime = ex.get("runtime") or "an isolated sandbox"
    framework = ex.get("framework") or "the project's web framework"
    lines.append("The application was built from this repository and started unmodified (runtime: %s, framework: "
                 "%s), with no access to the internet. The vulnerable code was reached over HTTP like any client "
                 "would." % (runtime, framework))
    poc = issue.get("poc") if isinstance(issue.get("poc"), Mapping) else {}
    if poc.get("command"):
        command = str(poc["command"])
        where = (" (`app` is the application's address inside the sandbox: use the host and port where you run "
                 "it)") if "://app:" in command or "://app/" in command else ""
        lines += ["", "Request that triggers it%s:" % where, "", "```", command, "```"]
    if ex.get("how"):
        lines += ["", "What was observed: %s." % str(ex["how"]).rstrip(".")]
    controls = [c for c in (ex.get("controls") or []) if isinstance(c, Mapping)]
    if controls:
        names = ", ".join("%s (%s)" % (c.get("name"), "passed" if c.get("passed") else "failed") for c in controls)
        lines.append("Control requests sent in the same run: %s." % names)
    fix = issue.get("fix") if isinstance(issue.get("fix"), Mapping) else {}
    if fix.get("outcome") == "proven" and fix.get("diff"):
        steps = [s for s in ((fix.get("validation") or {}).get("steps") or []) if isinstance(s, Mapping)]
        proven = "; ".join(_PROOF_STEPS.get(str(s.get("name")), str(s.get("name"))) for s in steps if s.get("passed"))
        lines += ["", "## Proven fix", "", "The change below (%s) was applied in the same sandbox: %s." % (
            fix.get("strategy") or "minimal patch", proven or "the exploit stopped working"),
            "", "```diff", str(fix["diff"]).rstrip("\n"), "```"]
    return "\n".join(lines)


def jsspector_findings(document: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The report's ``issues`` as the ``findings`` Satori's verification-aware parser reads."""
    out: List[Dict[str, Any]] = []
    for issue in document.get("issues") or []:
        if not isinstance(issue, Mapping):
            continue
        file, line = _location(issue)
        if not file or not line:
            continue
        family = str(issue.get("family") or "")
        title = _TITLES.get(family) or str(issue.get("description") or issue.get("rule_id") or "Finding").split(".")[0]
        where = _entry(issue) or "%s:%d" % (file, line)
        finding: Dict[str, Any] = {
            "title": "%s · %s in %s" % (TOOL, title, where),
            "class": str(issue.get("rule_id") or family or "pyspector"),
            "description": str(issue.get("description") or title) + _reproduction_text(issue),
            "severity": str(issue.get("severity") or "").lower() or None,
            "cwe": issue.get("cwe"),
            "remediation": issue.get("remediation"),
            "resource": "%s:%d" % (file, line),
            "sink": {"file": file, "line": line},
            "file": file,
            "line": line,
            "fingerprint": issue.get("fingerprint") or issue.get("finding_id"),
        }
        source = issue.get("source") if isinstance(issue.get("source"), Mapping) else {}
        if source.get("expression"):
            finding["source"] = {"expr": source["expression"]}
        sink = issue.get("sink") if isinstance(issue.get("sink"), Mapping) else {}
        if sink.get("function"):
            finding["function"] = sink["function"]
        entry = _entry(issue)
        if entry:
            finding["entry"] = entry
        if issue.get("code"):
            finding["affected"] = "```python\n%s\n```" % str(issue["code"]).rstrip("\n")
        exploitation = _exploitation(issue)
        if exploitation is not None:
            finding["exploitation"] = exploitation
        if exploitation is not None and exploitation["outcome"] == "verified" and isinstance(issue.get("poc"), Mapping):
            finding["poc"] = dict(issue["poc"])
        fix = issue.get("fix") if isinstance(issue.get("fix"), Mapping) else None
        if fix is not None and fix.get("diff"):
            finding["fix"] = {k: fix[k] for k in ("outcome", "strategy", "file", "diff", "benign_status") if k in fix}
        out.append({k: v for k, v in finding.items() if v not in (None, "")})
    return out


__all__ = ["TOOL", "jsspector_findings"]
