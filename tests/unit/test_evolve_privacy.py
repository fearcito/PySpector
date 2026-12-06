import json

import pytest

from pyspector.evolve import privacy
from pyspector.evolve.canonical import with_id
from test_evolve_samples import detection_recipe, exploit_recipe, fix_recipe, mutate, sanitizer_detection_recipe, source_detection_recipe


def codes(text, **kw):
    return {v.code for v in privacy.lint_text(text, **kw)}


# (text, expected code that must be reported)
VIOLATING_TEXT = [
    # URLs and hosts
    ("https://example.com/path", "url"),
    ("http://127.0.0.1:8000/x", "url"),
    ("ssh://git@host/repo.git", "url"),
    ("postgres://user:pw@db/app", "url"),
    ("see www.acme.io for details", "url"),
    ("api.acme.com", "hostname"),
    ("db.internal", "hostname"),
    ("billing.corp:5432", "hostname"),
    # repositories
    ("acme/webapp", "repository"),
    ("octocat/Hello-World", "repository"),
    ("fastapi/fastapi", "repository"),
    ("my-org/some_repo.js", "relative-path"),
    # paths
    ("/home/alice/project/app.py", "absolute-path"),
    ("/etc/nginx/nginx.conf", "absolute-path"),
    ("~/work/secret", "absolute-path"),
    ("C:\\Users\\bob\\repo\\app.py", "absolute-path"),
    ("./config/settings.py", "relative-path"),
    ("../../escape", "relative-path"),
    ("src/app/views.py", "relative-path"),
    ("pkg/sub/mod", "relative-path"),
    ("views.py", "file-path"),
    ("settings.toml", "file-path"),
    ("requirements.lock", "file-path"),
    ("handler.js", "file-path"),
    # routes
    ("/api/users/<int:uid>", "route-path"),
    ("/admin", "route-path"),
    ("/v1/orders/{order_id}", "route-path"),
    # source locations
    ("app.py:12", "source-location"),
    ("failed at line 88", "source-location"),
    ("views.py(41)", "source-location"),
    # IP / e-mail
    ("10.0.0.5", "ip-address"),
    ("connect to 192.168.1.20 now", "ip-address"),
    ("169.254.169.254", "ip-address"),
    ("fe80::1", "ip-address"),
    ("2001:db8::ff00:42:8329", "ip-address"),
    ("alice@example.com", "email"),
    ("git@github.com:acme/repo.git", "email"),
    # credentials
    ("AKIAIOSFODNN7EXAMPLE", "credential"),
    ("ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "credential"),
    ("xoxb-1234567890-abcdef", "credential"),
    ("sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2", "credential"),
    ("Authorization: Bearer abcdefghijkl123456", "credential"),
    ("Basic dXNlcjpwYXNzd29yZA==", "credential"),
    ("password = hunter2", "credential"),
    ("api_key: abc123", "credential"),
    ("-----BEGIN RSA PRIVATE KEY-----", "credential"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig", "credential"),
    ("token=zzz", "credential"),
    # entropy
    ("a1B2c3D4e5F6g7H8i9J0kLmN", "high-entropy-string"),
    ("0123456789abcdef0123456789abcdef", "high-entropy-string"),
    ("Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg9x", "high-entropy-string"),
    # canaries
    ("pys0123456789abcdef", "canary"),
    ("jss-canary-abc123", "canary"),
    ("canary-deadbeefcafe", "canary"),
    ("CANARY 0123456789abcdef", "canary"),
    # payloads
    ("; cat /etc/passwd", "payload"),
    ("$(id)", "payload"),
    ("`whoami`", "payload"),
    ("a && b", "payload"),
    ("x | nc host", "payload"),
    ("../../etc/passwd", "payload"),
    ("%2e%2e%2f", "payload"),
    ("x%00.png", "payload"),
    ("' OR 1=1 --", "payload"),
    ("1 UNION SELECT password FROM users", "payload"),
    ("'; DROP TABLE users", "payload"),
    ("<script>alert(1)</script>", "payload"),
    ("<img src=x onerror=alert(1)>", "payload"),
    ("javascript:alert(1)", "payload"),
    ("{{7*7}}", "payload"),
    ("{% for x in y %}", "payload"),
    ("${jndi:ldap://x}", "payload"),
    ("__import__('os').system('id')", "payload"),
    ("().__class__.__mro__", "payload"),
    ("eval(input())", "payload"),
    ("a%0d%0aSet-Cookie: x", "payload"),
    ("line1\r\nline2", "payload"),
    ("!!python/object/apply:os.system", "payload"),
    ("gopher://x", "payload"),
    ("77*91", "payload"),
    # responses
    ("HTTP/1.1 200 OK", "response"),
    ("Content-Type: text/html", "response"),
    ("Set-Cookie: session=abc", "response"),
    ("Traceback (most recent call last):", "response"),
    ("uid=1000(alice) gid=1000", "response"),
    ('{"user": "alice", "id": 4}', "response"),
    ("<html><body>hi</body></html>", "response"),
    # customer identifiers
    ("123e4567-e89b-12d3-a456-426614174000", "customer-id"),
    ("customer_48211", "customer-id"),
    ("cust-0042", "customer-id"),
    ("acct 99812", "customer-id"),
    ("tenant_id=7788", "customer-id"),
    ("cus_Nf3hQ9sdkW2xYz", "customer-id"),
    ("1234567890123", "customer-id"),
    # literals
    ('the value is "hunter-two"', "string-literal"),
    ("name = 'alice'", "string-literal"),
]


@pytest.mark.parametrize("text,code", VIOLATING_TEXT)
def test_text_violations_detected(text, code):
    assert code in codes(text), (text, codes(text))


CLEAN_TEXT = [
    "use the native route",
    "move the entry to the query string",
    "argument-is-directly-tainted",
    "canary-file",
    "planned-sink-marker",
    "command-injection",
    "http-query",
    "os.system",
    "flask.app.route",
    "shell_injectable",
    "ShellSanitized",
    "the sink argument carries the value",
    "a",
    "return",
    "GET",
    "version 2",
    "response-contains",
    'the "return" literal and "self" are fine',
    "0.5",
    "42",
    "",
]


@pytest.mark.parametrize("text", CLEAN_TEXT)
def test_clean_text_has_no_violations(text):
    assert privacy.lint_text(text) == [], (text, privacy.lint_text(text))


def test_violations_never_leak_the_matched_text():
    secret = "AKIAIOSFODNN7EXAMPLE"
    found = privacy.lint_text("key " + secret)
    assert found
    blob = json.dumps([v.to_dict() for v in found])
    assert secret not in blob and "AKIA" not in blob


def test_private_terms_are_rejected_case_insensitively():
    assert codes("Contoso-Internal-Thing", private_terms=["contoso-internal"]) == {"private-term"}
    assert privacy.lint_text("harmless", private_terms=["contoso"]) == []
    assert privacy.lint_text("harmless", private_terms=["", "zzz"]) == []


def test_lint_text_requires_a_string():
    with pytest.raises(TypeError):
        privacy.lint_text(5)  # type: ignore[arg-type]


def test_shannon_entropy_basics():
    assert privacy.shannon_entropy("") == 0.0
    assert privacy.shannon_entropy("aaaa") == 0.0
    assert privacy.shannon_entropy("abcd") == pytest.approx(2.0)


# ---- recipes ---------------------------------------------------------------------------------

@pytest.mark.parametrize("factory", [exploit_recipe, fix_recipe, detection_recipe, source_detection_recipe, sanitizer_detection_recipe])
def test_valid_recipes_are_clean(factory):
    assert privacy.lint_recipe(factory()) == []


def test_recipe_with_full_maturity_state_is_clean():
    r = mutate(exploit_recipe(), maturity="stable",
               gates={"peer_reviewed": True, "review_sha256": "ab" * 32, "positive_fixtures": 2, "negative_fixtures": 1, "holdout_passed": True},
               stats={"matched": 3, "attempted": 3, "sink_reached": 2, "oracle_verified": 2, "duration_s": 11.25, "docker_minutes": 0.4},
               evidence={"events": 3, "positive_passes": 2, "negative_passes": 1, "holdout_positive_passes": 1, "independent_repositories": 2},
               quarantine=None)
    assert privacy.lint_recipe(r) == []


def test_id_and_sha_fields_are_the_only_hex_exemptions():
    r = exploit_recipe()
    assert privacy.lint_recipe(r) == []
    bad = dict(r, id="not-a-hex-id-at-all")
    assert any(v.path == "id" for v in privacy.lint_recipe(bad))
    r2 = mutate(r, gates={"review_sha256": "zz"})
    assert any(v.path == "gates.review_sha256" for v in privacy.lint_recipe(r2))


@pytest.mark.parametrize("key", ["repo", "repository", "commit", "file", "path", "route", "url", "payload", "canary", "credential",
                                 "password", "token", "secret", "response", "poc", "command", "before", "after", "diff", "snippet",
                                 "email", "customer", "request", "headers", "cookie", "host", "ip"])
def test_forbidden_keys_rejected_at_top_level(key):
    r = dict(exploit_recipe())
    r[key] = "x"
    assert any(v.code == "forbidden-key" and v.path == key for v in privacy.lint_recipe(r)), key


def test_forbidden_key_with_empty_value_is_not_a_leak():
    r = dict(exploit_recipe(), repo="", payload=None, route=[], diff={})
    assert not any(v.code == "forbidden-key" for v in privacy.lint_recipe(r))


@pytest.mark.parametrize("key", ["repo_name", "customer_id", "response_text", "email_address", "payload_text", "filename"])
def test_compound_forbidden_keys_rejected_outside_params(key):
    r = dict(exploit_recipe(), **{key: "x"})
    assert any(v.code == "forbidden-key" for v in privacy.lint_recipe(r)), key


def test_params_allow_compound_names_but_not_exact_private_keys():
    ok = mutate(fix_recipe(), params={"reject_absolute_path": True, "allowed_schemes": ["https"]})
    assert privacy.lint_recipe(ok) == []
    bad = mutate(fix_recipe(), params={"path": "x"})
    assert any(v.code == "forbidden-key" for v in privacy.lint_recipe(bad))


def test_free_strings_must_be_vocabulary_tokens():
    r = mutate(fix_recipe(), params={"label": "Some Free Text"})
    assert any(v.code == "string-literal" for v in privacy.lint_recipe(r))
    r = mutate(exploit_recipe(), preconditions=["Route Resolved"])
    assert any(v.code == "string-literal" for v in privacy.lint_recipe(r))


@pytest.mark.parametrize("value,code", [
    ("https://evil.example/x", "url"),
    ("acme/webapp", "repository"),
    ("/api/users", "route-path"),
    ("pys0123456789abcdef", "canary"),
    ("10.1.2.3", "ip-address"),
    ("a@b.co", "email"),
    ("AKIAIOSFODNN7EXAMPLE", "credential"),
])
def test_private_values_inside_recipe_fields_are_caught(value, code):
    r = mutate(fix_recipe(), params={"note": value})
    assert code in {v.code for v in privacy.lint_recipe(r)}, (value, privacy.lint_recipe(r))


@pytest.mark.parametrize("word", ["ls", "cat", "whoami", "sleep", "curl", "bash", "rm", "echo", "id"])
def test_bare_command_words_in_params_are_payloads(word):
    r = mutate(fix_recipe(), params={"arg": word})
    assert any(v.code == "payload" for v in privacy.lint_recipe(r)), word


def test_concrete_payload_in_a_vocabulary_field_is_caught():
    r = mutate(exploit_recipe(), preconditions=["; rm -rf /"])
    assert {"payload", "string-literal"} & {v.code for v in privacy.lint_recipe(r)}


def test_callee_must_be_an_identifier_and_not_a_domain_or_file():
    ok = detection_recipe()
    assert privacy.lint_recipe(ok) == []
    for callee, code in (("evil.com", "hostname"), ("settings.py", "file-path"), ("os.system('x')", "string-literal"),
                         ("a b", "string-literal"), ("AKIAIOSFODNN7EXAMPLE", "credential")):
        r = mutate(ok, capability=dict(ok["capability"], callee=callee))
        assert code in {v.code for v in privacy.lint_recipe(r)}, callee
    for fine in ("flask.app.route", "threading.local", "requests.Response.json", "django.http.HttpResponse"):
        r = mutate(ok, capability=dict(ok["capability"], callee=fine))
        assert privacy.lint_recipe(r) == [], fine


def test_private_terms_apply_to_keys_and_values():
    r = mutate(fix_recipe(), params={"contosoapp": "x", "mode": "contosoapp-mode"})
    found = privacy.lint_recipe(r, private_terms=["ContosoApp"])
    assert {v.path for v in found} >= {"params.contosoapp", "params.mode"}


def test_lint_recipe_is_deterministic_and_sorted():
    r = dict(fix_recipe(), repo="x", url="y", payload="z")
    first = privacy.lint_recipe(r)
    assert first == privacy.lint_recipe(dict(reversed(list(r.items()))))
    assert first == sorted(first)


def test_lint_recipe_requires_a_mapping():
    with pytest.raises(TypeError):
        privacy.lint_recipe("x")  # type: ignore[arg-type]


def test_lint_corpus_reports_dirty_and_unparseable_files(tmp_path):
    good = exploit_recipe()
    bad = dict(fix_recipe(), repo="acme/webapp")
    base = tmp_path / "fix-recipes" / "recipes" / "command-injection"
    base.mkdir(parents=True)
    (tmp_path / "exploit-recipes" / "recipes").mkdir(parents=True)
    (tmp_path / "exploit-recipes" / "recipes" / "ok.json").write_text(json.dumps(good))
    (base / "dirty.json").write_text(json.dumps(bad))
    (base / "broken.json").write_text("{not json")
    (tmp_path / "manifest.json").write_text(json.dumps({"anything": "/etc/passwd"}))
    result = privacy.lint_corpus(tmp_path)
    assert sorted(result) == ["fix-recipes/recipes/command-injection/broken.json", "fix-recipes/recipes/command-injection/dirty.json"]
    assert result["fix-recipes/recipes/command-injection/broken.json"][0].code == "unparseable"
    assert any(v.code == "forbidden-key" for v in result["fix-recipes/recipes/command-injection/dirty.json"])


def test_lint_corpus_of_missing_directory_is_clean(tmp_path):
    assert privacy.lint_corpus(tmp_path / "nope") == {}


def test_packaged_corpus_has_no_privacy_violations():
    from pyspector.evolve.corpus import packaged_corpus_dir

    assert privacy.lint_corpus(packaged_corpus_dir()) == {}
