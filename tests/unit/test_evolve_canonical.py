import copy
import json

import pytest

from pyspector.evolve import canonical
from test_evolve_samples import detection_recipe, exploit_recipe, fix_recipe, mutate


def test_id_is_16_hex_and_content_derived():
    r = exploit_recipe()
    assert len(r["id"]) == 16 and int(r["id"], 16) >= 0
    assert canonical.canonical_id(r) == r["id"]
    assert canonical.has_canonical_id(r)
    assert canonical.canonical_sha256(r).startswith(r["id"])
    assert len(canonical.canonical_sha256(r)) == 64


def test_id_stable_across_key_order():
    r = fix_recipe()
    shuffled = {k: r[k] for k in reversed(list(r))}
    shuffled["applicability"] = {k: r["applicability"][k] for k in reversed(list(r["applicability"]))}
    assert canonical.canonical_id(shuffled) == r["id"]


def test_id_stable_across_whitespace_and_serialisation():
    r = detection_recipe()
    pretty = json.dumps(r, indent=8)
    compact = json.dumps(r, separators=(",", ":"))
    assert canonical.canonical_id(canonical.parse_recipe_text(pretty)) == r["id"]
    assert canonical.canonical_id(canonical.parse_recipe_text(compact.encode())) == r["id"]
    assert canonical.canonical_id(canonical.parse_recipe_text(canonical.dump_recipe(r))) == r["id"]


@pytest.mark.parametrize("field,value", [
    ("id", "0" * 16),
    ("maturity", "stable"),
    ("gates", {"peer_reviewed": True, "review_sha256": "a" * 64}),
    ("stats", {"attempted": 9}),
    ("evidence", {"events": 3}),
    ("quarantine", {"reasons": ["false-match"]}),
])
def test_ignored_fields_do_not_change_the_id(field, value):
    r = exploit_recipe()
    changed = copy.deepcopy(r)
    changed[field] = value
    assert canonical.canonical_id(changed) == r["id"]
    assert field in canonical.IGNORED_FIELDS


def test_semantic_changes_change_the_id():
    r = exploit_recipe()
    ids = {r["id"]}
    for change in (
        {"operators": ["use-native-route", "move-entry-to-body", "select-oracle-family"]},
        {"oracle_family": "response-contains"},
        {"preconditions": ["route-resolved"]},
        {"negative_constraints": []},
        {"controls": ["planned-sink-marker", "oracle-observed", "negative-control", "legitimate-control"]},
    ):
        ids.add(mutate(r, **change)["id"])
    assert len(ids) == 6
    app = dict(r["applicability"], framework="django")
    assert mutate(r, applicability=app)["id"] not in ids


def test_set_like_lists_are_order_and_duplicate_insensitive():
    r = exploit_recipe()
    other = copy.deepcopy(r)
    other["operators"] = list(reversed(r["operators"])) + [r["operators"][0]]
    other["controls"] = list(reversed(r["controls"]))
    other["preconditions"] = list(reversed(r["preconditions"]))
    assert canonical.canonical_id(other) == r["id"]
    d = detection_recipe()
    swapped = copy.deepcopy(d)
    swapped["predicates"] = list(reversed(d["predicates"]))
    assert canonical.canonical_id(swapped) == d["id"]


def test_none_in_applicability_equals_absent():
    r = fix_recipe()
    with_none = copy.deepcopy(r)
    with_none["applicability"]["framework"] = None
    assert canonical.canonical_id(with_none) == r["id"]


def test_canonical_json_is_compact_ascii_and_excludes_ignored_fields():
    r = exploit_recipe(maturity="stable")
    text = canonical.canonical_json(r)
    assert " " not in text.replace("use native", "")
    for field in canonical.IGNORED_FIELDS:
        assert '"%s":' % field not in text
    assert text.isascii()


def test_non_dict_recipe_text_rejected():
    with pytest.raises(ValueError):
        canonical.parse_recipe_text("[1, 2]")


def test_with_id_sets_canonical_id_and_does_not_mutate_input():
    raw = {"schema_version": 2, "kind": "fix", "operator": "import-allowlist"}
    out = canonical.with_id(raw)
    assert "id" not in raw and out["id"] == canonical.canonical_id(raw)


def test_v1_documents_get_an_id_too():
    v1 = {"schema_version": 1, "id": "b36bc982634e80e4", "class": "ssrf", "sink": "fetch", "deterministic": False}
    assert len(canonical.canonical_id(v1)) == 16
