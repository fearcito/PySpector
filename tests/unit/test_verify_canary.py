"""Canary tokens, numeric operands, canary files and callback URLs."""
from __future__ import annotations

import re

import pytest

from pyspector.verify.oracle.canary import (
    Canary, CanaryFactory, NumericOperands, is_safe_marker, token_from_callback_path,
)


def _is_prime(n):
    return n > 1 and all(n % d for d in range(2, int(n ** 0.5) + 1))


def test_seeded_factories_are_deterministic_and_seed_sensitive():
    def draw(seed):
        f = CanaryFactory(seed=seed)
        return (f.token().token, f.marker(), f.operands(), f.file_name(), f.callback_url("http://o:1"))
    assert draw(7) == draw(7)
    assert draw(7) != draw(8)
    assert draw("a") == draw("a") and draw(b"a") == draw("a")


def test_unseeded_factories_are_fresh():
    seen = {CanaryFactory().token().token for _ in range(50)}
    assert len(seen) == 50
    f = CanaryFactory()
    assert f.token().token != f.token().token


def test_tokens_are_safe_in_shell_sql_html_url_contexts():
    f = CanaryFactory(seed=1)
    for _ in range(100):
        t = f.token("x").token
        assert is_safe_marker(t) and re.fullmatch(r"[a-z][a-z0-9]+", t) and len(t) >= 16
        assert t == re.sub(r"[^a-z0-9]", "", t)
    assert not is_safe_marker("") and not is_safe_marker("1abc123") and not is_safe_marker("ab'c1234")
    assert not is_safe_marker("Abcdef12") and not is_safe_marker("abc def")


def test_token_entropy_parameter_and_prefix():
    f = CanaryFactory(seed=2, prefix="zz")
    assert f.token().token.startswith("zz") and len(f.token(nbytes=4).token) == 2 + 8
    with pytest.raises(ValueError):
        f.token(nbytes=2)
    with pytest.raises(ValueError):
        CanaryFactory(prefix="Bad Prefix")


def test_operands_are_distinct_three_or_four_digit_primes():
    f = CanaryFactory(seed=3)
    for _ in range(200):
        ops = f.operands()
        assert isinstance(ops, NumericOperands)
        assert ops.a != ops.b and _is_prime(ops.a) and _is_prime(ops.b)
        assert 100 < ops.a < 10000 and 100 < ops.b < 10000
        assert ops.product == ops.a * ops.b and 10000 <= ops.product < 10 ** 8
        assert ops.expression == "%d*%d" % (ops.a, ops.b) and ops.tokens == [ops.expression]


def test_product_detection_is_standalone_number_and_expression_echo_is_distinguished():
    ops = NumericOperands(1013, 2711)
    assert ops.product == 2746243
    assert ops.in_text("result: 2746243\n") and ops.in_text(b"total=2746243,")
    assert not ops.in_text("12746243") and not ops.in_text("27462431") and not ops.in_text("1013*2711")
    assert ops.echoes_expression("you said 1013 * 2711") and not ops.echoes_expression("2746243")
    assert not ops.in_text(None) and not ops.echoes_expression(None)


def test_issued_tokens_feed_the_probe():
    f = CanaryFactory(seed=4)
    a = f.token()
    m = f.marker()
    ops = f.operands()
    path = f.file_path("/tmp/pyspector-canary")
    assert f.issued[:2] == [a.token, m] and ops.expression in f.issued
    assert len(f.issued) == len(set(f.issued)) and f.issued[-1] in path


def test_canary_files_live_under_the_directory_with_posix_join():
    f = CanaryFactory(seed=5)
    p = f.file_path("/work/canaries/", "pwn", ".flag")
    assert p.startswith("/work/canaries/") and p.endswith("_pwn.flag") and "//" not in p
    name = f.file_name("A b!")
    assert "/" not in name and name.endswith("_ab.txt")
    with pytest.raises(ValueError):
        f.file_path("")


def test_callback_urls_roundtrip_through_the_path_parser():
    f = CanaryFactory(seed=6)
    t = f.token("cb")
    url = f.callback_url("http://oracle:8080/", token=t)
    assert url == "http://oracle:8080/cb/%s" % t.token
    assert token_from_callback_path("/cb/%s" % t.token) == t.token
    assert token_from_callback_path("/cb/%s?x=1" % t.token) == t.token
    assert token_from_callback_path("/other/%s" % t.token) is None
    assert token_from_callback_path("/cb/NOT-A-TOKEN") is None
    fresh = f.callback_url("http://o", path="/hooks/ssrf/")
    assert fresh.startswith("http://o/hooks/ssrf/") and token_from_callback_path(fresh[len("http://o"):], "hooks/ssrf")
    assert f.callback_host("oracle", 80) == "oracle:80" and f.callback_host("oracle") == "oracle"


def test_canary_value_object():
    c = Canary("pysabc123", "label")
    assert str(c) == "pysabc123" and c.in_text("x pysabc123 y") and c.in_text(b"pysabc123")
    assert not c.in_text("nothing") and not c.in_text(None)
