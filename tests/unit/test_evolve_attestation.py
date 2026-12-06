"""Promotion attestation: binding, tamper detection, signatures, staleness, schema."""
import copy
import json

import pytest

from pyspector.evolve import attestation as att
from pyspector.evolve import governance
from pyspector.evolve.canonical import canonical_sha256, with_id
from test_evolve_samples import DROP, exploit_recipe, fix_recipe, mutate

CHECKS = [(name, True, "ok") for name in att.MANDATORY_CHECKS]
KEY = b"unit-test-key-not-a-secret"


@pytest.fixture(autouse=True)
def no_ambient_key(monkeypatch):
    monkeypatch.delenv(att.KEY_ENV, raising=False)
    monkeypatch.delenv(att.KEY_FILE_ENV, raising=False)


def make(recipes=None, **kw):
    recipes = recipes or [exploit_recipe(), fix_recipe()]
    return recipes, att.create_attestation(recipes, CHECKS, "approve", base_manifest_sha256="b" * 64, **kw)


def test_roundtrip_verifies_and_schema_is_valid():
    recipes, a = make()
    assert att.schema_errors(a) == []
    assert a["reviewer"] == {"kind": "tool", "tool": att.TOOL_NAME, "version": "1"}
    assert a["artifact_sha256"] == att.artifact_digest(recipes) and "signature" not in a
    v = att.verify_attestation(a, recipes, base_manifest_sha256="b" * 64)
    assert v.ok and v.reasons == [] and not v.signed and bool(v)


def test_artifact_digest_is_order_independent_and_ignores_engine_fields():
    r1, r2 = exploit_recipe(), fix_recipe()
    assert att.artifact_digest([r1, r2]) == att.artifact_digest([r2, r1])
    promoted = dict(r1, maturity="stable", gates={"peer_reviewed": False}, stats={"matched": 3})
    assert att.artifact_digest([promoted, r2]) == att.artifact_digest([r1, r2])
    assert att.artifact_digest([r1]) != att.artifact_digest([r1, r2])


def test_per_recipe_hash_matches_canonical_sha():
    recipes, a = make()
    by_id = {e["id"]: e["sha256"] for e in a["recipes"]}
    assert all(by_id[r["id"]] == canonical_sha256(r) for r in recipes)


def test_tampered_recipe_fails():
    recipes, a = make()
    tampered = [mutate(recipes[0], operators=["use-native-route", "encode-as-json", "select-oracle-family"]), recipes[1]]
    v = att.verify_attestation(a, tampered)
    assert not v.ok and "artifact-sha-mismatch" in v.reasons and ("recipe-set-mismatch" in v.reasons or "recipe-sha-mismatch" in v.reasons)


def test_extra_or_missing_recipe_fails():
    recipes, a = make()
    extra = recipes + [exploit_recipe(operators=["use-native-route", "move-entry-to-body", "select-oracle-family"])]
    assert "recipe-set-mismatch" in att.verify_attestation(a, extra).reasons
    assert "recipe-set-mismatch" in att.verify_attestation(a, recipes[:1]).reasons
    assert "no-staged-recipes" in att.verify_attestation(a, []).reasons


def test_tampered_attestation_fields_fail():
    recipes, a = make()
    cases = {
        "artifact_sha256": lambda x: x.__setitem__("artifact_sha256", "0" * 64),
        "decision": lambda x: x.__setitem__("decision", "reject"),
        "check": lambda x: x["checks"][0].__setitem__("passed", False),
        "policy": lambda x: x.__setitem__("policy", "other"),
        "recipe-sha": lambda x: x["recipes"][0].__setitem__("sha256", "1" * 64),
        "reviewer": lambda x: x["reviewer"].__setitem__("kind", "person"),
        "extra-key": lambda x: x.__setitem__("approved_by", "someone"),
        "drop-check": lambda x: x["checks"].pop(0),
        "base": lambda x: x.__setitem__("base_manifest_sha256", "c" * 64),
    }
    for name, tamper in cases.items():
        bad = copy.deepcopy(a)
        tamper(bad)
        v = att.verify_attestation(bad, recipes, base_manifest_sha256="b" * 64)
        assert not v.ok, name


def test_wrong_sha_with_rebuilt_recipe_list_still_fails():
    recipes, a = make()
    bad = copy.deepcopy(a)
    bad["artifact_sha256"] = att.artifact_digest(recipes[:1])
    assert not att.verify_attestation(bad, recipes).ok


def test_reject_decision_fails_verification_and_cannot_be_forged_approve():
    recipes = [exploit_recipe()]
    rej = att.create_attestation(recipes, [(n, n != "privacy", "x") for n in att.MANDATORY_CHECKS], "reject")
    v = att.verify_attestation(rej, recipes)
    assert not v.ok and "attestation-not-approved" in v.reasons and "attestation-check-failed:privacy" in v.reasons
    forged = dict(rej, decision="approve")
    assert not att.verify_attestation(forged, recipes).ok
    with pytest.raises(att.AttestationError):
        att.create_attestation(recipes, [(n, n != "privacy", "x") for n in att.MANDATORY_CHECKS], "approve")
    with pytest.raises(att.AttestationError):
        att.create_attestation(recipes, [("applicability", True, "x")], "approve")      # mandatory checks missing
    with pytest.raises(att.AttestationError):
        att.create_attestation([], CHECKS, "approve")


def test_stale_base_manifest_fails():
    recipes, a = make()
    v = att.verify_attestation(a, recipes, base_manifest_sha256="d" * 64)
    assert not v.ok and v.reasons == ["stale-base-manifest"]
    assert att.verify_attestation(a, recipes).ok                      # not checked when the caller does not know it


def test_manifest_digest_ignores_version_and_formatting():
    base = {"recipes": {"exploit": {"a" * 16: "1" * 64}, "fix": {}, "detection": {}}, "schema_version": 2}
    bumped = dict(base, corpus_version="0.0.9", manifest_version=5)
    assert att.manifest_digest(base) == att.manifest_digest(bumped)
    assert att.manifest_digest(None) == att.manifest_digest({}) == att.EMPTY_MANIFEST_SHA256
    other = {"recipes": {"exploit": {"a" * 16: "2" * 64}}}
    assert att.manifest_digest(other) != att.manifest_digest(base)


# --------------------------------------------------------------------------------------------
# signatures
# --------------------------------------------------------------------------------------------

def test_signed_attestation_verifies_and_key_enforces_signature(monkeypatch):
    recipes = [exploit_recipe()]
    signed = att.create_attestation(recipes, CHECKS, "approve", key=KEY)
    assert signed["signature"]["alg"] == "hmac-sha256" and att.schema_errors(signed) == []
    v = att.verify_attestation(signed, recipes, key=KEY)
    assert v.ok and v.signed
    # with a key configured, an unsigned attestation fails
    unsigned = att.create_attestation(recipes, CHECKS, "approve", key=b"")
    assert "signature" not in unsigned
    assert att.verify_attestation(unsigned, recipes, key=KEY).reasons == ["signature-missing"]
    # a forged signature / wrong key fails
    forged = copy.deepcopy(signed)
    forged["signature"]["value"] = "0" * 64
    assert att.verify_attestation(forged, recipes, key=KEY).reasons == ["signature-invalid"]
    assert att.verify_attestation(signed, recipes, key=b"another-key").reasons == ["signature-invalid"]
    # tampering any signed field invalidates the signature
    changed = copy.deepcopy(signed)
    changed["created_at"] = "2000-01-01T00:00:00Z"
    assert att.verify_attestation(changed, recipes, key=KEY).reasons == ["signature-invalid"]


def test_key_from_env_and_key_file(monkeypatch, tmp_path):
    recipes = [exploit_recipe()]
    monkeypatch.setenv(att.KEY_ENV, "env-key-value")
    a = att.create_attestation(recipes, CHECKS, "approve")
    assert "signature" in a and att.verify_attestation(a, recipes).ok
    stripped = {k: v for k, v in a.items() if k != "signature"}
    assert att.verify_attestation(stripped, recipes).reasons == ["signature-missing"]      # env key => signature required
    monkeypatch.delenv(att.KEY_ENV)
    keyfile = tmp_path / "attest.key"
    keyfile.write_text("file-key-value\n")
    monkeypatch.setenv(att.KEY_FILE_ENV, str(keyfile))
    b = att.create_attestation(recipes, CHECKS, "approve")
    assert att.verify_attestation(b, recipes).signed
    assert "env-key-value" not in json.dumps(b) and "file-key-value" not in json.dumps(b)    # never stored in the document
    keyfile.unlink()
    with pytest.raises(att.AttestationError):
        att.load_key()
    assert "signature-key-unreadable" in att.verify_attestation(b, recipes).reasons


def test_require_signature_without_key_fails_closed():
    recipes = [exploit_recipe()]
    a = att.create_attestation(recipes, CHECKS, "approve")
    assert att.verify_attestation(a, recipes).ok
    assert att.verify_attestation(a, recipes, require_signature=True).reasons == ["signature-key-unavailable"]
    signed = att.create_attestation(recipes, CHECKS, "approve", key=KEY)
    v = att.verify_attestation(signed, recipes)                           # no key to verify with, not required
    assert v.ok and v.warnings == ["signature-present-but-unverifiable"] and not v.signed


def test_malformed_input_never_raises():
    recipes = [exploit_recipe()]
    for junk in (None, [], "x", 3, {}, {"schema_version": 1}):
        assert not att.verify_attestation(junk, recipes).ok
    _, a = make(recipes)
    assert not att.verify_attestation(a, [object()]).ok


def test_recipe_attestation_is_governance_compatible():
    recipes, a = make()
    for recipe in recipes:
        per = att.recipe_attestation(a, recipe)
        assert governance.attestation_errors(per, canonical_sha256(recipe)) == []
        assert governance.attestation_errors(per, "0" * 64) == ["attestation-not-bound-to-artifact"]
    rej = att.create_attestation(recipes, [(n, False, "") for n in att.MANDATORY_CHECKS], "reject")
    assert governance.attestation_errors(att.recipe_attestation(rej, recipes[0]), canonical_sha256(recipes[0]))


def test_fixture_counts_roundtrip_and_load_dump(tmp_path):
    recipes = [exploit_recipe()]
    a = att.create_attestation(recipes, CHECKS, "approve", fixtures={recipes[0]["id"]: (2, 1)})
    assert att.fixture_counts(a) == {recipes[0]["id"]: (2, 1)}
    path = tmp_path / "a.json"
    path.write_text(att.dump_attestation(a))
    assert att.load_attestation(path) == a and att.load_attestation(a) == a
    path.write_text("[1]")
    with pytest.raises(att.AttestationError):
        att.load_attestation(path)
    with pytest.raises(att.AttestationError):
        att.load_attestation(tmp_path / "missing.json")


def test_demotion_kind_pinning():
    recipes = [exploit_recipe()]
    a = att.create_attestation(recipes, CHECKS, "approve", kind="demotion")
    assert att.verify_attestation(a, recipes, kind="demotion").ok
    assert att.verify_attestation(a, recipes, kind="promotion").reasons == ["attestation-kind"]
