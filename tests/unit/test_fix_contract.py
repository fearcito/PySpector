"""Behavioural-contract inference: shell skeleton -> argv words, refusals, argument classification."""
from __future__ import annotations

import shlex

import libcst as cst
import pytest

from pyspector.fix.contract import (
    ContractRefusal,
    classify_argument,
    constant_skeleton,
    contract_from_expression,
    infer_shell_contract,
    is_whole_token,
)
from pyspector.fix.cstutil import Part


def contract(code: str):
    build, c = contract_from_expression(cst.parse_expression(code))
    return build, c


def words(code: str):
    """Each word as a list of ``text`` / ``<expr>`` tokens."""
    _, c = contract(code)
    return [["<%s>" % s.part.node.value if s.kind == "expr" and hasattr(s.part.node, "value") else
             (s.text if s.kind == "lit" else "<expr>") for s in w.segments] for w in c.words]


def refusal(code: str) -> str:
    with pytest.raises(ContractRefusal) as err:
        contract(code)
    return err.value.reason


def test_unquoted_whole_tokens_and_literals():
    assert words('f"ping -c 1 {host}"') == [["ping"], ["-c"], ["1"], ["<host>"]]
    _, c = contract('f"ping -c 1 {host}"')
    assert c.command == "ping" and c.interpolations == 1
    assert [is_whole_token(w) for w in c.words] == [False, False, False, True]


def test_quoted_forms_and_affixes():
    assert words("f\"echo '{a}' \\\"{b}\\\" --x={c}y\"") == [["echo"], ["<a>"], ["<b>"], ["--x=", "<c>", "y"]]
    assert words("f\"echo 'a {b} c'\"") == [["echo"], ["a ", "<b>", " c"]]
    assert words("f\"echo '' {y}\"") == [["echo"], [], ["<y>"]]       # an empty quoted word is still a word
    assert words("f\"echo a\\\\ b {c}\"") == [["echo"], ["a", " ", "b"], ["<c>"]]    # escaped space: one word


def test_double_quote_escapes_and_literal_specials_inside_quotes():
    assert words("f\"echo '|&;<>*?[]{{}}~#!' {a}\"") == [["echo"], ["|&;<>*?[]{}~#!"], ["<a>"]]
    assert words("f'echo \"a | b ; c\" {a}'")[1] == ["a | b ; c"]
    assert words("f'echo \"\\\\\\\\ \\\\\" x\" {a}'")[1] == ['\\ " x']


def test_constant_skeleton_and_parts():
    build, _ = contract('"ls " + p + " -l"')
    assert constant_skeleton(build.parts) == "ls {} -l"
    assert constant_skeleton(build.parts, "<X>") == "ls <X> -l"


@pytest.mark.parametrize("code,fragment", [
    ('f"a {x} | b"', "pipe"),
    ('f"a {x} > f"', "output redirect"),
    ('f"a {x} < f"', "input redirect"),
    ('f"a {x} && b"', "'&'"),
    ('f"a {x} || b"', "pipe"),
    ('f"a; b {x}"', "separator"),
    ('f"a {x} &"', "'&'"),
    ('f"a *.c {x}"', "glob"),
    ('f"a ?.c {x}"', "glob"),
    ('f"a [x] {x}"', "glob"),
    ('f"a $HOME {x}"', "'$'"),
    ('f"a \\"$HOME\\" {x}"', "'$'"),
    ('f"a `b` {x}"', "backtick"),
    ('f"a \\"`b`\\" {x}"', "double quotes"),
    ('f"(a) {x}"', "subshell"),
    ('f"a ~ {x}"', "tilde"),
    ('f"a #{x}"', "comment"),
    ('f"a {{b}} {x}"', "brace"),
    ('f"a !x {x}"', "history"),
    ('f"A=1 b {x}"', "environment assignment"),
    ('f"a\\nb {x}"', "newline"),
    ('f"a\\rb {x}"', "whitespace"),
    ('f"a \\"b\\\\\\nc\\" {x}"', "backslash-newline"),
    ('f"a b\\\\"', "nothing to fix"),
    ('f"a \'{x}"', "unbalanced"),
    ('f"a \\"{x}"', "unbalanced"),
    ('f"a \\\\{x}"', "backslash"),
    ('f"a \\"\\\\{x}\\""', "backslash"),
    ('f"{x} a"', "program"),
    ('f"\'{x}\' a"', "program"),
    ('f"cd {x}"', "builtin"),
    ('f"source {x}"', "builtin"),
    ('f"if {x}"', "builtin"),
    ('f"sh -c {x}"', "script"),
    ('f"/bin/bash -lc \'{x}\'"', "script"),
    ('f"sudo env sh -c \'{x}\'"', "script"),
    ('f"cmd /c {x}"', "script"),
    ('f"powershell -Command {x}"', "script"),
    ('f"python -c {x}"', "script"),
    ('f"python3.11 -c {x}"', "script"),
    ('f"node -e {x}"', "script"),
    ('f"ssh h {x}"', "forwards"),
    ('f"su -c {x}"', "forwards"),
    ('f"watch {x}"', "forwards"),
    ('f"awk {x}"', "program"),
    ('f"sed {x}"', "program"),
    ('f"find . -exec {x}"', "runs another command"),
    ('f"find . -execdir {x} ;"', "separator"),
])
def test_contract_refusals(code, fragment):
    assert fragment.lower() in refusal(code).lower()


def test_safe_uses_of_interpreters_and_wrappers_are_accepted():
    assert words('f"python tool.py {x}"')[-1] == ["<x>"]
    assert words('f"python3 -m json.tool {x}"')[-1] == ["<x>"]
    assert words('f"sudo ls -l {x}"')[-1] == ["<x>"]
    assert words('f"env LANG=C ls {x}"')[:2] == [["env"], ["LANG=C"]]
    assert words('f"git log --oneline -- {x}"')[-1] == ["<x>"]
    assert words('f"echo \\"a;b\\" {x}"')[1] == ["a;b"]


def test_nothing_to_fix_and_unparseable_builds():
    assert "nothing to fix" in refusal('"ls -l"')
    assert "statically" in refusal('foo(x)') or "recognisable" in refusal('foo(x)')
    assert "unsupported" in refusal('"%r" % x')


def test_pre_quoted_value_inside_quotes_is_refused_outside_is_fine():
    assert "double quoting" in refusal("f\"echo '{shlex.quote(x)}'\"")
    assert words('f"echo {shlex.quote(x)} y"')[1] == ["<x>"]


def test_placeholder_digits_in_literals_do_not_confuse_the_shlex_crosscheck():
    # literal text that looks like our placeholder tokens must not break the tokenisation check
    assert words('f"echo PYSPH0X0Z PYSPH0 {a} 5 {b}6"') == [["echo"], ["PYSPH0X0Z"], ["PYSPH0"], ["<a>"], ["5"], ["<b>", "6"]]


@pytest.mark.parametrize("skeleton", [
    "ls -l", "echo 'a b' c", 'echo "a b" c', "echo a\\ b", "grep -r -- x y", "tar -czf out.tgz dir", "echo ''",
    'echo "it\'s"', "echo 'say \"hi\"'", "awk-like x",
])
def test_own_tokeniser_agrees_with_shlex_on_literal_commands(skeleton):
    c = infer_shell_contract([Part(kind="lit", text=skeleton + " "), Part(kind="expr", node=cst.Name("x"))])
    literal_words = [w.literal_text for w in c.words if w.is_literal]
    assert literal_words == shlex.split(skeleton)
    assert c.words[-1].is_whole_token


def test_empty_command_and_empty_program_refused():
    with pytest.raises(ContractRefusal, match="empty"):
        infer_shell_contract([Part(kind="lit", text="   ")])
    with pytest.raises(ContractRefusal, match="program"):
        infer_shell_contract([Part(kind="expr", node=cst.Name("x"))])
    with pytest.raises(ContractRefusal, match="program name is empty"):
        infer_shell_contract([Part(kind="lit", text="'' x "), Part(kind="expr", node=cst.Name("y"))])


def test_classify_argument_kinds():
    def kind(code):
        return classify_argument(cst.parse_expression(code))

    assert kind('["ls", x]').kind == "structured"
    assert kind('("ls", x)').kind == "structured"
    assert kind('"ls -l"').kind == "constant"
    assert kind('f"ls {x}"').kind == "string-built" and kind('f"ls {x}"').form == "f-string"
    assert kind('"ls " + x').form == "concat"
    assert kind('"ls %s" % x').form == "percent"
    assert kind('"ls {}".format(x)').form == "format"
    assert kind("cmd").kind == "opaque" and "cmd" in kind("cmd").reason
    assert kind("build(x)").kind == "opaque"
    assert kind('f"ls {x!r}"').kind == "unsupported"
