"""Interprocedural taint trace: source -> assign -> call-arg -> param -> return -> sink.

The trace is built beside the engine's taint state; these tests pin its content (kinds, files,
functions, expressions), the shortest-chain rule, the length bound, determinism, and the guarantee
that provenance never changes *which* findings are reported (flows the engine cannot see stay
unreported; flows it sees always carry a trace).
"""
from __future__ import annotations

import ast
import json
import tempfile
import warnings
from pathlib import Path
from typing import Any, Dict, List

import pytest

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import get_default_rules

HEADER = "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"


def _encode(src: str) -> str:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore")
        return json.dumps(ast.parse(src), cls=AstEncoder)


def scan(files: Dict[str, str]) -> list:
    data = [{"file_path": n, "content": c, "ast_json": _encode(c)} for n, c in files.items()]
    with tempfile.TemporaryDirectory(prefix="pys_trace_") as root:
        return list(run_scan(root, get_default_rules(), {"exclude": []}, data))


def payloads(files: Dict[str, str], rule: str = "PY103") -> List[Dict[str, Any]]:
    return [json.loads(i.semantic_json) for i in sorted(scan(files), key=lambda i: (i.file_path, i.line_number)) if i.rule_id == rule]


def kinds(d: Dict[str, Any]) -> List[str]:
    return [t["kind"] for t in d["trace"]]


# ---------------------------------------------------------------------------------------------
# chains across statements and functions
# ---------------------------------------------------------------------------------------------

def test_assignment_chain_in_one_function() -> None:
    src = HEADER + (
        "@app.route('/x')\ndef h():\n    a = request.args.get('q')\n    b = a.strip()\n    c = b\n    os.system(c)\n"
    )
    (d,) = payloads({"chain.py": src})
    assert kinds(d) == ["source", "assign", "assign", "assign", "sink"]
    assert [t["line"] for t in d["trace"]] == [6, 6, 7, 8, 9]
    assert d["source"]["name"] == "q" and d["trace"][0]["expression"] == "request.args.get('q')"


def test_call_argument_param_chain_across_functions_and_files() -> None:
    helpers = "import os\n\ndef run_it(cmd):\n    os.system(cmd)\n"
    views = (
        "from flask import Flask, request\nfrom helpers import run_it\napp = Flask(__name__)\n"
        "@app.route('/x')\ndef h():\n    v = request.args.get('q')\n    run_it(v)\n"
    )
    (d,) = payloads({"helpers.py": helpers, "views.py": views})
    assert kinds(d) == ["source", "assign", "call-arg", "param", "sink"]
    files = [t["file"] for t in d["trace"]]
    assert files == ["views.py", "views.py", "views.py", "helpers.py", "helpers.py"]
    assert [t["function"] for t in d["trace"]] == ["h", "h", "h", "run_it", "run_it"]
    assert d["trace"][3]["note"].startswith("parameter `cmd`")
    assert d["function"]["qualname"] == "run_it"          # the sink's function ...
    assert d["framework"]["route"]["handler"] == "h"       # ... but the entry point is the handler
    assert d["framework"]["route"]["path"] == "/x"
    assert d["flow_shape"] == "wrapper-call"


def test_return_value_chain() -> None:
    src = HEADER + (
        "def read_arg():\n    return request.args.get('x')\n"
        "@app.route('/r')\ndef h():\n    v = read_arg()\n    os.system(v)\n"
    )
    (d,) = payloads({"ret.py": src})
    ks = kinds(d)
    assert ks[0] == "source" and ks[-1] == "sink"
    assert "return" in ks and "call-arg" in ks and "assign" in ks
    assert ks.index("return") < ks.index("call-arg") < len(ks) - 1
    assert d["trace"][0]["function"] == "read_arg"
    assert d["trace"][ks.index("return")]["function"] == "read_arg"


def test_class_attribute_chain_uses_a_field_step() -> None:
    src = HEADER + (
        "class Svc:\n"
        "    def load(self):\n        tmp = request.args.get('cmd')\n        self.cmd = tmp\n"
        "    def run(self):\n        os.system(self.cmd)\n"
    )
    (d,) = payloads({"svc.py": src})
    ks = kinds(d)
    assert ks[0] == "source" and ks[-1] == "sink" and "field" in ks
    assert d["function"]["qualname"] == "Svc.run"


def test_loop_variable_chain() -> None:
    src = HEADER + (
        "@app.route('/l')\ndef h():\n    items = request.args.getlist('x')\n    for it in items:\n        os.system(it)\n"
    )
    (d,) = payloads({"loop.py": src})
    ks = kinds(d)
    assert ks[0] == "source" and ks[-1] == "sink"
    assert any("loop variable" in t["note"] for t in d["trace"])
    assert d["source"]["name"] == "x"


def test_with_binding_chain() -> None:
    src = HEADER + (
        "@app.route('/w')\ndef h():\n    p = request.args.get('p')\n    with open(p) as fh:\n        os.system(fh)\n"
    )
    issues = [i for i in scan({"with_.py": src}) if i.rule_id in ("PY103", "OPEN1149")]
    assert issues
    for i in issues:
        d = json.loads(i.semantic_json)
        assert d["source"]["name"] == "p" and d["trace"][-1]["kind"] == "sink"


# ---------------------------------------------------------------------------------------------
# shortest chain, bound, determinism
# ---------------------------------------------------------------------------------------------

def test_shortest_chain_wins_at_a_join() -> None:
    src = HEADER + (
        "@app.route('/j')\ndef h(flag):\n"
        "    v = request.args.get('long')\n"
        "    if flag:\n        w = v\n    else:\n        w = request.args.get('short')\n"
        "    os.system(w)\n"
    )
    (d,) = payloads({"join.py": src})
    assert d["source"]["name"] == "short"
    assert kinds(d) == ["source", "assign", "sink"]


def test_trace_is_bounded_but_keeps_source_and_sink() -> None:
    body = "    v0 = request.args.get('q')\n" + "".join(f"    v{i + 1} = v{i}\n" for i in range(80)) + "    os.system(v80)\n"
    src = HEADER + "@app.route('/b')\ndef h():\n" + body
    (d,) = payloads({"long.py": src})
    assert len(d["trace"]) <= 26
    assert d["trace"][0]["kind"] == "source" and d["trace"][-1]["kind"] == "sink"
    assert any("elided" in t["note"] for t in d["trace"])


def test_trace_is_deterministic_across_runs() -> None:
    src = HEADER + (
        "def helper(a):\n    os.system(a)\n"
        "@app.route('/d')\ndef h():\n    v = request.args.get('q')\n    helper(v)\n    helper(v + 'x')\n"
    )
    runs = {tuple(sorted(i.semantic_json for i in scan({"det.py": src}))) for _ in range(6)}
    assert len(runs) == 1


def test_no_duplicate_consecutive_steps() -> None:
    src = HEADER + "@app.route('/x')\ndef h():\n    v = request.args.get('q')\n    os.system(v)\n"
    (d,) = payloads({"dup.py": src})
    sites = [(t["kind"], t["line"], t["col"]) for t in d["trace"]]
    assert all(a != b for a, b in zip(sites, sites[1:]))


# ---------------------------------------------------------------------------------------------
# provenance must not change detection
# ---------------------------------------------------------------------------------------------

def test_untraceable_taint_still_reports_with_an_unknown_source() -> None:
    # taint reaches `run` through the engine's name-based call-site seeding of an unrelated method
    src = (
        "import os\n"
        "class A:\n    def run(self, cmd):\n        os.system(cmd)\n"
        "def caller(request):\n    x = request.GET.get('a')\n    A().run(x)\n"
    )
    issues = [i for i in scan({"names.py": src}) if i.rule_id == "PY103"]
    assert len(issues) == 1
    d = json.loads(issues[0].semantic_json)
    assert d["source"] is not None and d["trace"][-1]["kind"] == "sink"
    assert d["source"]["kind"] in ("http-query", "unknown")


def test_untainted_and_sanitised_flows_stay_unreported() -> None:
    src = HEADER + (
        "import shlex\n"
        "@app.route('/s')\ndef h():\n"
        "    q = request.args.get('q')\n    safe = shlex.quote(q)\n    os.system('echo ' + safe)\n"
        "    os.system('echo static')\n"
    )
    assert [i for i in scan({"safe.py": src}) if i.rule_id in ("PY103", "PY102")] == []


def test_provenance_survives_branches_and_loops_without_hanging() -> None:
    src = HEADER + (
        "@app.route('/c')\ndef h(n):\n    v = request.args.get('q')\n    i = 0\n"
        "    while i < n:\n        if i % 2:\n            v = v + 'a'\n        else:\n            v = 'b' + v\n        i += 1\n"
        "    os.system(v)\n"
    )
    (d,) = payloads({"cycle.py": src})
    assert d["trace"][0]["kind"] == "source" and len(d["trace"]) <= 26
