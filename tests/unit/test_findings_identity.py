"""Stable finding identity: golden vectors, normalisation, and sensitivity/insensitivity properties."""
import hashlib
import json

import pytest

from pyspector.findings import identity as ident

BASE = dict(
    rule_id="PY103", family="command-injection", file="app.py", function="ping",
    sink_call="os.system", argument_selector="arg:0", source_kind="http-query",
    source_expression="request.args.get('host')",
)


def fid(**over):
    return ident.compute_finding_id(**dict(BASE, **over))


# ---- golden vectors -------------------------------------------------------------------------

def test_golden_vectors():
    assert fid() == "pys1-216ea0268f37ed1e"
    assert fid(occurrence_index=1) == "pys1-699b0452ac5afb7d"
    assert ident.compute_finding_id(rule_id="G101", family="hardcoded-secret", file="pkg/settings.py") == \
        "pys1-e84b4e3c43bf392f"
    assert ident.compute_finding_id(
        rule_id="PY101", family="sql-injection", file="views.py", function="View.post",
        sink_call="cursor.execute", argument_selector="arg:0", source_kind="http-json",
        source_expression='request.json["q"]') == "pys1-736c07b5b7614525"


def test_algorithm_matches_the_contract_independently():
    payload = json.dumps(
        ["PY103", "command-injection", "app.py", "ping", "os.system", "arg:0", "http-query",
         'request.args.get("host")', 0], separators=(",", ":"))
    expected = "pys1-" + hashlib.sha256(payload.encode()).hexdigest()[:16]
    assert fid() == expected
    assert ident.is_finding_id(expected)


def test_id_shape():
    value = fid()
    assert value.startswith("pys1-") and len(value) == 5 + 16
    assert ident.is_finding_id(value)
    assert not ident.is_finding_id("pys1-XYZ")
    assert not ident.is_finding_id("abc")
    assert not ident.is_finding_id(None)


# ---- insensitive to cosmetics and line numbers ------------------------------------------------

def test_compute_has_no_line_parameter():
    with pytest.raises(TypeError):
        ident.compute_finding_id(**BASE, line=10)  # type: ignore[call-arg]


def test_unchanged_when_only_lines_shift():
    from pyspector.findings.enrich import descriptor_from_issue

    class Issue:
        rule_id, description, severity, cwe, remediation = "PY103", "d", "High", "CWE-78", "r"
        file_path, code = "app.py", "os.system(request.args.get('host'))"
        semantic_json = None

        def __init__(self, line):
            self.line_number = line

        def get_fingerprint(self):
            return "fp%d" % self.line_number

    a, b = descriptor_from_issue(Issue(7)), descriptor_from_issue(Issue(407))
    assert a.finding_id == b.finding_id
    assert a.fingerprint != b.fingerprint  # the legacy fingerprint is line dependent, the id is not


def test_whitespace_quote_and_comment_normalisation_keeps_id():
    ref = fid()
    assert fid(source_expression='request.args.get( "host" )') == ref
    assert fid(source_expression="request.args.get('host')   # the host") == ref
    assert fid(source_expression="request . args . get ( 'host' )") == ref
    assert fid(file="./app.py") == ref
    assert fid(file="sub/../app.py") == ref
    assert fid(sink_call="os.system()") == ref
    assert fid(sink_call=" os . system ") == ref
    assert fid(source_kind="HTTP-Query") == ref


def test_file_is_made_relative_to_root_and_posix():
    ref = fid(file="pkg/app.py")
    assert fid(file="/work/repo/pkg/app.py", root="/work/repo") == ref
    assert fid(file="pkg\\app.py") == ref
    assert fid(file="/work/repo/pkg/app.py", root="/work/repo/") == ref


# ---- sensitive to every semantic component -----------------------------------------------------

@pytest.mark.parametrize("override", [
    {"rule_id": "PY102"},
    {"family": "code-injection"},
    {"function": "pong"},
    {"function": "View.ping"},
    {"sink_call": "subprocess.run"},
    {"argument_selector": "arg:1"},
    {"argument_selector": "kw:cmd"},
    {"source_kind": "http-form"},
    {"source_expression": "request.args.get('cmd')"},
    {"source_expression": "request.args.get('host2')"},
    {"file": "other.py"},
    {"file": "pkg/app.py"},
    {"occurrence_index": 1},
])
def test_changes_when_a_component_changes(override):
    assert fid(**override) != fid()


def test_ids_are_distinct_across_all_variations():
    overrides = [
        {}, {"rule_id": "PY102"}, {"family": "x"}, {"function": "g"}, {"sink_call": "eval"},
        {"argument_selector": "arg:2"}, {"source_kind": "cli"}, {"source_expression": "input()"},
        {"file": "z.py"}, {"occurrence_index": 3},
    ]
    assert len({fid(**o) for o in overrides}) == len(overrides)


def test_string_literal_contents_are_significant():
    assert fid(source_expression="request.args.get('a b')") != fid(source_expression="request.args.get('a  b')")
    assert fid(source_expression="request.args.get('Host')") != fid(source_expression="request.args.get('host')")


# ---- normalisation helpers -----------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("a  +   b", "a+b"),
    ("not  x", "not x"),
    ("f( 'x' ,\n  y )", 'f("x",y)'),
    ("x  # trailing", "x"),
    ("'it\"s'", "'it\"s'"),
    ("'abc'", '"abc"'),
    ('F"{a}"', 'f"{a}"'),
    ("rb'\\d'", 'rb"\\d"'),
    ("'''doc'''", '"""doc"""'),
    ("a.b  .c", "a.b.c"),
    ("", ""),
    (None, ""),
    ("'unterminated", "'unterminated"),
])
def test_canonical_expression(raw, expected):
    assert ident.canonical_expression(raw) == expected


def test_canonical_expression_never_raises_and_is_idempotent():
    for text in ["((", "'''", "\\", "a\\\nb", "f'{", "#", "x = 'a' 'b'", "\x00", "é + 'ü'"]:
        once = ident.canonical_expression(text)
        assert ident.canonical_expression(once) == once


def test_hash_hash_in_strings_is_not_a_comment():
    assert ident.canonical_expression("f('#not a comment') # real") == 'f("#not a comment")'


def test_normalize_path():
    assert ident.normalize_path("a\\b\\c.py") == "a/b/c.py"
    assert ident.normalize_path("./a//b/../c.py") == "a/c.py"
    assert ident.normalize_path("/r/a.py", "/r") == "a.py"
    assert ident.normalize_path("/rr/a.py", "/r") == "/rr/a.py"  # prefix of a sibling dir is not inside
    assert ident.normalize_path(None) == ""
    assert ident.normalize_path("/r", "/r") == "."


def test_normalize_whitespace_and_call_and_function():
    assert ident.normalize_whitespace("  a \n\t b  ") == "a b"
    assert ident.normalize_whitespace(None) == ""
    assert ident.normalize_call("await  loop.run_in_executor()") == "loop.run_in_executor"
    assert ident.normalize_function("<module>") == ""
    assert ident.normalize_function(None) == ""
    assert ident.normalize_function(" A . b ") == "A.b"
    assert ident.normalize_quotes("'x'") == '"x"'


def test_argument_selector():
    assert ident.argument_selector(index=0) == "arg:0"
    assert ident.argument_selector(keyword="cmd", index=3) == "kw:cmd"
    assert ident.argument_selector(receiver=True, index=0) == "receiver"
    assert ident.argument_selector(expression="  a +  b ") == "expr:a+b"
    assert ident.argument_selector() == "none"


# ---- occurrence indexes ---------------------------------------------------------------------

def test_occurrence_indexes_ordered_by_position_within_a_key():
    key_a, key_b = ("a",), ("b",)
    entries = [(key_a, (30, 0)), (key_b, (5, 0)), (key_a, (10, 4)), (key_a, (10, 2)), (key_b, (1, 0))]
    result = ident.assign_occurrence_indexes(entries)
    assert result == [2, 1, 1, 0, 0]
    assert ident.assign_occurrence_indexes([]) == []


def test_occurrence_index_ties_keep_input_order():
    assert ident.assign_occurrence_indexes([(("k",), (1, 1)), (("k",), (1, 1))]) == [0, 1]


def test_occurrence_index_is_stable_when_lines_shift_uniformly():
    comps = ident.make_components(rule_id="LOG741", family="log-injection", file="a.py", function="f",
                                  sink_call="logging.info", argument_selector="arg:1")
    first = [(comps.key(), (10, 0)), (comps.key(), (12, 0)), (comps.key(), (20, 0))]
    shifted = [(comps.key(), (110, 0)), (comps.key(), (112, 0)), (comps.key(), (120, 0))]
    ids1 = [comps.finding_id(i) for i in ident.assign_occurrence_indexes(first)]
    ids2 = [comps.finding_id(i) for i in ident.assign_occurrence_indexes(shifted)]
    assert ids1 == ids2 and len(set(ids1)) == 3


def test_legacy_fingerprint_is_sha1_of_the_v1_string():
    expected = hashlib.sha1(b"R|f.py|3|x = 1").hexdigest()
    assert ident.legacy_fingerprint("R", "f.py", 3, "  x = 1 ") == expected
