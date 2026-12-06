"""Regression manifests: building, validation, partition by repository, leakage, merge/update, privacy."""
import json
import os
import stat

import pytest

from pyspector.evolve import governance, regressions as rg
from pyspector.evolve.stats import OutcomeEvent

SEED = "unit-seed"


def case(repo, outcome="verified", **over):
    base = {"repository": repo, "revision": "rev-" + repo, "class": "command-injection", "sink_family": "os-system",
            "framework": "flask", "entry_shape": "query-field", "flow_shape": "direct", "source_kind": "http-query",
            "expected_outcome": outcome, "finding_id": "pys1-" + "a" * 16}
    base.update(over)
    return base


def cases(n=12):
    out = [case("owner/repo%d" % i) for i in range(n)]
    out += [case("owner/safe%d" % i, "not-reproduced") for i in range(4)]
    return out


def build(**kw):
    return rg.build_manifest(cases(), seed=SEED, **kw)


def test_build_labels_partitions_and_pseudonyms():
    manifest, private = build()
    assert len(manifest.cases) == 16
    assert {c["label"] for c in manifest.cases} == {"positive", "negative"}
    assert sum(c["label"] == "negative" for c in manifest.cases) == 4
    assert {c["partition"] for c in manifest.cases} == {"train", "holdout"}
    blob = json.dumps(manifest.to_dict())
    for needle in ("owner/", "repo0", "rev-", "pys1-", "revision", "finding"):
        assert needle not in blob
    assert all(c["repository_token"].startswith("repo-") and c["case_id"].startswith("case-") for c in manifest.cases)
    assert rg.validate_manifest(manifest.to_dict()) == []
    assert rg.verify_partitions(manifest, private) == []
    assert set(private["cases"]) == {c["case_id"] for c in manifest.cases}
    assert {m["repository"] for m in private["cases"].values()} >= {"owner/repo0"}


def test_partition_is_by_repository_and_matches_governance():
    manifest, private = build()
    for c in manifest.cases:
        repo = private["cases"][c["case_id"]]["repository"]
        assert c["partition"] == governance.repository_partition(repo, seed=SEED, holdout_percent=30) == rg.partition_of(repo, SEED)
    # several cases of one repository stay together, whatever their findings
    many = [case("owner/same", finding_id="pys1-%016x" % i, revision="r%d" % i) for i in range(5)]
    m, _ = rg.build_manifest(many, seed=SEED)
    assert len({c["partition"] for c in m.cases}) == 1 and len({c["repository_token"] for c in m.cases}) == 1
    # stable under reordering, changes with the seed, case-insensitive on the repository
    m1, _ = rg.build_manifest(list(reversed(cases())), seed=SEED)
    assert m1.to_dict() == build()[0].to_dict()
    assert rg.partition_of("Owner/Repo", SEED) == rg.partition_of("owner/repo", SEED)
    other = rg.build_manifest(cases(), seed="other-seed")[0]
    assert {(c["case_id"], c["partition"]) for c in other.cases} != {(c["case_id"], c["partition"]) for c in build()[0].cases}


def test_holdout_percent_changes_partition_sizes():
    few = rg.build_manifest(cases(60), seed=SEED, holdout_percent=10)[0]
    many = rg.build_manifest(cases(60), seed=SEED, holdout_percent=90)[0]
    count = lambda m: sum(c["partition"] == "holdout" for c in m.cases)      # noqa: E731
    assert count(few) < count(many)
    with pytest.raises(rg.ManifestError):
        rg.build_manifest(cases(), seed=SEED, holdout_percent=0)
    with pytest.raises(rg.ManifestError):
        rg.build_manifest(cases(), seed="Bad Seed")


@pytest.mark.parametrize("patch", [
    {"expected_outcome": "maybe"}, {"class": "made-up"}, {"framework": "rails"}, {"entry_shape": "carrier-pigeon"},
    {"repository": ""}, {"revision": None}, {"label": "negative"}, {"label": "weird"}, {"fixture": "/etc/passwd"},
    {"fixture": "../escape"}, {"source_kind": "mars"},
])
def test_invalid_case_inputs_are_rejected(patch):
    with pytest.raises(rg.ManifestError):
        rg.build_manifest([case("o/r", **patch)], seed=SEED)


def test_label_must_agree_with_outcome():
    with pytest.raises(rg.ManifestError):
        rg.build_manifest([case("o/r", "not-reproduced", label="positive")], seed=SEED)
    m, _ = rg.build_manifest([case("o/r", "not-reproduced", label="negative"), case("o/q", "proven")], seed=SEED)
    assert sorted(c["label"] for c in m.cases) == ["negative", "positive"]


def test_public_fixture_names_are_allowed():
    m, _ = rg.build_manifest([case("o/r", fixture="flask/cmd_basic".replace("_", "-"))], seed=SEED)
    assert m.cases[0]["fixture"] == "flask/cmd-basic"


def test_validate_manifest_is_strict_and_closed():
    doc = build()[0].to_dict()
    assert rg.validate_manifest(doc) == []
    bad = json.loads(json.dumps(doc))
    bad["cases"][0]["repository"] = "owner/name"
    assert any("unknown keys" in e for e in rg.validate_manifest(bad))
    bad = json.loads(json.dumps(doc))
    bad["cases"][0]["label"] = "unknown"
    assert rg.validate_manifest(bad)
    bad = json.loads(json.dumps(doc))
    bad["cases"].append(dict(bad["cases"][0]))
    assert any("duplicate" in e for e in rg.validate_manifest(bad))
    bad = json.loads(json.dumps(doc))
    other = next(c for c in bad["cases"] if c["partition"] != bad["cases"][0]["partition"])
    other["repository_token"] = bad["cases"][0]["repository_token"]
    assert any("both partitions" in e for e in rg.validate_manifest(bad))
    bad = json.loads(json.dumps(doc))
    bad["extra"] = 1
    bad["seed"] = "Not A Token!"
    bad["holdout_percent"] = 100
    bad["schema_version"] = 9
    assert len(rg.validate_manifest(bad)) >= 4
    bad = json.loads(json.dumps(doc))
    bad["derived_from"] = {"nothex": ["x"]}
    assert rg.validate_manifest(bad)
    assert rg.validate_manifest([]) == ["manifest must be a JSON object"]
    assert rg.validate_manifest({"cases": "x"})
    # errors never echo values
    bad = json.loads(json.dumps(doc))
    bad["cases"][0]["sink_family"] = "SENTINEL value"
    assert all("SENTINEL" not in e for e in rg.validate_manifest(bad))


def test_label_contradiction_is_a_validation_error():
    doc = build()[0].to_dict()
    doc["cases"][0]["expected_outcome"] = "not-reproduced" if doc["cases"][0]["label"] == "positive" else "verified"
    assert any("contradicts" in e for e in rg.validate_manifest(doc))


def test_save_load_roundtrip_and_private_file_permissions(tmp_path):
    manifest, private = build()
    path = tmp_path / "regs" / "main.json"
    rg.save_manifest(manifest, path, private)
    assert rg.load_manifest(path).to_dict() == manifest.to_dict()
    ppath = rg.private_path(path)
    assert ppath.name == "main.private.json" and stat.S_IMODE(os.stat(ppath).st_mode) == 0o600
    assert "owner/repo0" in ppath.read_text() and "owner/repo0" not in path.read_text()
    path.write_text("{bad")
    with pytest.raises(rg.ManifestError):
        rg.load_manifest(path)
    path.write_text(json.dumps({"schema_version": 1}))
    with pytest.raises(rg.ManifestError):
        rg.load_manifest(path)
    with pytest.raises(rg.ManifestError):
        rg.load_manifest(tmp_path / "absent.json")
    bad = rg.RegressionManifest(seed="BAD SEED")
    with pytest.raises(rg.ManifestError):
        rg.save_manifest(bad, tmp_path / "bad.json")


def test_merge_and_update():
    a, pa = rg.build_manifest(cases(6), seed=SEED)
    b, pb = rg.build_manifest(cases(12)[3:] + [case("owner/new", "static-only")], seed=SEED)
    merged = rg.merge_manifests(a, b)
    ids_ = {c["case_id"] for c in a.cases} | {c["case_id"] for c in b.cases}
    assert {c["case_id"] for c in merged.cases} == ids_ and len(merged.cases) == len(ids_)
    assert rg.merge_manifests(merged, a).to_dict() == merged.to_dict()             # idempotent
    with pytest.raises(rg.ManifestError):
        rg.merge_manifests(a, rg.build_manifest(cases(2), seed="another")[0])
    with pytest.raises(rg.ManifestError):
        rg.merge_manifests(a, rg.build_manifest(cases(2), seed=SEED, holdout_percent=50)[0])
    flipped = "holdout" if a.cases[0]["partition"] == "train" else "train"
    clash = rg.RegressionManifest(SEED, 30, [dict(a.cases[0], partition=flipped)])
    with pytest.raises(rg.ManifestError):
        rg.merge_manifests(a, clash)
    updated, private = rg.update_manifest(a, [case("owner/fresh")], pa)
    assert len(updated.cases) == len(a.cases) + 1
    assert any(m["repository"] == "owner/fresh" for m in private["cases"].values()) and len(private["cases"]) == len(updated.cases)
    assert rg.verify_partitions(updated, private) == []
    assert len(a.cases) == 10                                                          # inputs are not mutated


def test_verify_partitions_detects_tampering():
    manifest, private = build()
    victim = manifest.cases[0]
    victim["partition"] = "holdout" if victim["partition"] == "train" else "train"
    assert any("partition" in p for p in rg.verify_partitions(manifest, private))
    manifest2, private2 = build()
    manifest2.cases[0]["repository_token"] = "repo-" + "0" * 12
    assert any("token" in p for p in rg.verify_partitions(manifest2, private2))
    assert any("provenance" in p for p in rg.verify_partitions(manifest2, {"cases": {}}))


# --------------------------------------------------------------------------------------------
# derivation / leakage
# --------------------------------------------------------------------------------------------

RID = "0123456789abcdef"


def test_derived_repositories_never_measure_their_recipe():
    manifest, private = build()
    derived_repos = ["owner/repo0", "owner/repo1", "owner/safe0"]
    rg.record_derivation(manifest, RID, derived_repos, private)
    assert private["derived_from"][RID] == sorted(derived_repos)
    assert all(t.startswith("repo-") for t in manifest.derived_from[RID])
    assert "owner/" not in json.dumps(manifest.to_dict())
    tokens = set(manifest.derived_from[RID])
    for part in ("train", "holdout"):
        cs = rg.evaluation_cases(manifest, RID, partition=part)
        assert cs and not any(c["repository_token"] in tokens for c in cs)
    everything = rg.evaluation_cases(manifest, None)
    assert len(everything) == len(manifest.cases) and len(rg.evaluation_cases(manifest, RID)) < len(everything)
    assert all(c["label"] == "negative" for c in rg.evaluation_cases(manifest, RID, label="negative"))
    assert all(c["class"] == "command-injection" for c in rg.evaluation_cases(manifest, RID, class_="command-injection"))
    assert rg.evaluation_cases(manifest, RID, class_="ssti") == []
    with pytest.raises(rg.ManifestError):
        rg.record_derivation(manifest, "nothex", ["o/r"])
    assert rg.validate_manifest(manifest.to_dict()) == []


def test_leakage_checker_flags_every_violation():
    manifest, _ = build()
    rg.record_derivation(manifest, RID, ["owner/repo0", "owner/repo1"])
    derived_cases = [c["case_id"] for c in manifest.cases if c["repository_token"] in manifest.derived_from[RID]]
    clean_cases = [c["case_id"] for c in rg.evaluation_cases(manifest, RID)]
    assert rg.check_leakage(manifest, {RID: clean_cases}) == []
    leaks = rg.check_leakage(manifest, {RID: clean_cases + derived_cases[:1], "f" * 16: ["case-" + "0" * 12]})
    assert {(l.code, l.recipe_id) for l in leaks} == {("derived-case-measured", RID), ("unknown-case", "f" * 16)}
    events = [OutcomeEvent(recipe_id=RID, repository="owner/repo0", partition="holdout", oracle_verified=True),
              OutcomeEvent(recipe_id=RID, repository="owner/other", partition="holdout", oracle_verified=True),
              OutcomeEvent(recipe_id=RID, partition="holdout")]
    ev_leaks = rg.check_leakage(manifest, events=events)
    assert [l.code for l in ev_leaks] == ["derived-repository-measured"]
    assert rg.check_leakage(manifest, events=[{"recipe_id": RID, "repository": "owner/repo0", "partition": "train"}]) == []
    split = rg.RegressionManifest(SEED, 30, [dict(manifest.cases[0]), dict(manifest.cases[1], repository_token=manifest.cases[0]["repository_token"],
                                                                         partition="holdout" if manifest.cases[0]["partition"] == "train" else "train")])
    assert any(l.code == "split-repository" for l in rg.check_leakage(split))


def test_summary_counts_and_warnings():
    manifest, _ = build()
    s = rg.summary(manifest)
    assert s["cases"] == 16 and s["by_label"] == {"negative": 4, "positive": 12}
    assert s["by_class"] == {"command-injection": 16} and s["by_framework"] == {"flask": 16}
    assert s["repositories"]["total"] == 16 and s["repositories"]["train"] + s["repositories"]["holdout"] == 16
    assert sum(s["by_partition"].values()) == 16
    lonely = rg.build_manifest([case("o/a")], seed=SEED)[0]
    assert {"no-negative-cases", "fewer-than-two-holdout-repositories"} <= set(rg.summary(lonely)["warnings"])
    assert "no-positive-cases" in rg.summary(rg.build_manifest([case("o/a", "not-reproduced")], seed=SEED)[0])["warnings"]
    assert rg.summary(rg.RegressionManifest(SEED))["warnings"] and rg.summary(rg.RegressionManifest(SEED))["cases"] == 0
