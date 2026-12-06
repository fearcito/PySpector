"""The repository-level benchmark: the committed manifest, the split by repository, the generated shape
repositories, the skip recording and validation.  Offline and deterministic (no verification engine is run)."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path

import pytest

from pyspector.evolve import benchmark as bm
from pyspector.evolve import regressions
from pyspector.evolve.benchmark import (
    Benchmark,
    BenchmarkError,
    Expected,
    RepoSpec,
    build_benchmark,
    catalog_specs,
    choose_seed,
    default_benchmark_path,
    facts_of_files,
    generated_files,
    load_benchmark,
    save_benchmark,
    split_problems,
    validate_document,
)

REPO = Path(__file__).resolve().parent.parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "apps"


@pytest.fixture(scope="module")
def committed() -> Benchmark:
    return load_benchmark(default_benchmark_path())


def small_catalog():
    def row(fixture, shape, label, expected, lift=""):
        return (fixture, "command-injection", shape, label, expected, "query-field", "concat", "http-query", lift, "")

    rows = [
        row("flask/gen_b64_query", "b64-single", "positive", Expected(1, 1, 0), "exploit"),
        row("flask/gen_b64_package", "b64-package", "positive", Expected(1, 1, 0), "exploit"),
        row("fastapi/gen_b64_query", "b64-single", "positive", Expected(1, 1, 0), "exploit"),
        row("django/gen_b64_query", "b64-single", "positive", Expected(1, 1, 0), "exploit"),
        row("flask/gen_b64_query_safe", "b64-safe", "negative", Expected(0, 0, 0)),
        row("fastapi/gen_b64_query_safe", "b64-safe", "negative", Expected(0, 0, 0)),
        row("flask/cmd_basic", "cmd", "positive", Expected(1, 1, 1)),
        row("aiohttp/gen_b64_query", "b64-single", "positive", Expected(1, 1, 0), "exploit"),
        row("django/gen_b64_query_safe", "b64-safe", "negative", Expected(0, 0, 0)),
        row("aiohttp/gen_b64_query_safe", "b64-safe", "negative", Expected(0, 0, 0)),
    ]
    saved = bm.CATALOG
    return rows, saved


# --------------------------------------------------------------------------------------------
# the committed manifest
# --------------------------------------------------------------------------------------------

def test_committed_manifest_is_valid_and_matches_the_catalog(committed):
    document = json.loads(default_benchmark_path().read_text(encoding="utf-8"))
    assert validate_document(document) == []
    # the data is generated from the catalog: regenerating (same salt, same recorded derivations) is a no-op
    by_token = {r.repository_token: r.id for r in committed.repos}
    derived = {rid: [by_token[t] for t in tokens] for rid, tokens in committed.manifest.derived_from.items()}
    regenerated = build_benchmark(catalog_specs(), seed=committed.seed, derived_from=derived)
    assert regenerated.to_dict() == committed.to_dict()


def test_every_framework_and_both_labels_are_covered(committed):
    assert set(committed.frameworks()) == {"flask", "fastapi", "django", "aiohttp"}
    for partition in ("train", "holdout"):
        side = committed.by_partition(partition)
        assert any(r.positive for r in side) and any(not r.positive for r in side)
        for framework in ("flask", "fastapi", "django", "aiohttp"):
            assert any(r.positive and r.framework == framework for r in side), (partition, framework)


def test_the_split_is_by_repository_and_structural(committed):
    for spec in committed.repos:
        assert spec.partition == regressions.partition_of(spec.id, committed.seed, committed.holdout_percent)
        assert spec.repository_token == regressions.repository_token(spec.id, committed.seed)
    tokens = {}
    for case in committed.manifest.cases:
        tokens.setdefault(case["repository_token"], set()).add(case["partition"])
    assert all(len(sides) == 1 for sides in tokens.values())            # no repository on both sides
    assert split_problems(committed.repos, committed.seed, committed.holdout_percent) == []
    holdout = len(committed.by_partition("holdout")) / float(len(committed.repos))
    assert 0.30 <= holdout <= 0.42
    # the seed was chosen from structure alone: the first qualifying salt of the sequence
    assert committed.seed == choose_seed(committed.repos, committed.holdout_percent)


def test_lift_shapes_are_positive_and_have_independent_train_evidence(committed):
    lifts = [r for r in committed.repos if r.lift]
    assert lifts and all(r.positive for r in lifts)
    assert {r.lift for r in lifts} == {"exploit", "fix"}
    groups = {}
    for spec in lifts:
        groups.setdefault(spec.group, []).append(spec)
    for group, members in groups.items():
        if len(members) < 3:
            continue
        train = [m for m in members if m.partition == "train"]
        assert len({m.framework for m in train}) >= 2, group
        assert any(m.partition == "holdout" for m in members), group
        assert any(not r.positive and r.group == group and r.partition == "train" for r in committed.repos), group


def test_negative_repositories_expect_nothing_and_positives_expect_a_proof(committed):
    for spec in committed.repos:
        exp = spec.expected
        assert exp.fix_proven <= exp.verified <= exp.static_candidates
        if spec.positive:
            assert exp.verified >= 1
        else:
            assert (exp.verified, exp.fix_proven) == (0, 0)


def test_the_manifest_holds_no_run_data(committed):
    text = default_benchmark_path().read_text(encoding="utf-8")
    for needle in ("pys1-", "canary", "/Users/", "/home/", "payload", "http://", "https://"):
        assert needle not in text
    assert committed.manifest.derived_from is not None
    train_tokens = {r.repository_token for r in committed.by_partition("train")}
    for rid, tokens in committed.manifest.derived_from.items():
        assert set(tokens) <= train_tokens, "recipe %s was derived from a holdout repository" % rid


def test_every_fixture_exists_and_the_runnable_set_records_its_skips(committed):
    runnable, skipped = committed.runnable()
    assert len(runnable) + len(skipped) == len(committed.repos)
    for spec in committed.repos:
        assert committed.has_fixture(spec), spec.fixture
    # nothing is dropped silently: every skip carries a reason
    assert all(s.reason for s in skipped)


# --------------------------------------------------------------------------------------------
# generated shape repositories
# --------------------------------------------------------------------------------------------

def generated_catalog_fixtures(committed):
    return sorted({r.fixture for r in committed.repos if r.fixture.split("/")[1].startswith("gen_")})


def test_generated_repositories_are_valid_python_and_deterministic(committed):
    fixtures = generated_catalog_fixtures(committed)
    assert len(fixtures) >= 20
    for fixture in fixtures:
        first = generated_files(fixture)
        assert first, fixture
        assert first == generated_files(fixture)                         # deterministic text
        for rel, text in first.items():
            if rel.endswith(".py"):
                ast.parse(text, rel)


def test_safe_variants_differ_from_vulnerable_ones_only_by_the_guard():
    vuln = generated_files("flask/gen_b64_query")["app.py"]
    safe = generated_files("flask/gen_b64_query_safe")["app.py"]
    assert "shlex.quote" in safe and "shlex" not in vuln
    assert generated_files("flask/gen_eval_checked")["app.py"] != generated_files("flask/gen_eval_data")["app.py"]
    assert "ALLOWED" in generated_files("flask/gen_attr_ns_safe")["app.py"]
    assert "ALLOWED" not in generated_files("flask/gen_attr_ns")["app.py"]


def test_unknown_or_impossible_generated_fixtures_are_none():
    assert generated_files("flask/cmd_basic") is None                    # a bundled fixture
    assert generated_files("flask/gen_no_such_shape") is None
    assert generated_files("rails/gen_b64_query") is None
    assert generated_files("django/gen_b64_json") is None                # no JSON transport for the Django generator


def test_materialize_is_byte_identical_and_normalises_commands(committed, tmp_path):
    spec = next(r for r in committed.repos if r.fixture == "flask/cmd_basic")
    a = committed.materialize(spec, tmp_path / "a")
    b = committed.materialize(spec, tmp_path / "b")
    assert (a / "app.py").read_bytes() == (b / "app.py").read_bytes()
    text = (a / "app.py").read_text(encoding="utf-8")
    assert "ping -c" not in text and 'os.system("echo ' in text           # every sandbox has echo
    with pytest.raises(FileExistsError):
        committed.materialize(spec, tmp_path / "a")                       # never overwrites a checkout


def test_package_layouts_have_different_shapes_from_single_files(committed):
    single = committed.shape_facts(committed.repo("flask-gen-b64-query"))
    package = committed.shape_facts(committed.repo("flask-gen-b64-package"))
    assert single["package_layout"] is False and package["package_layout"] is True
    assert package["app_factory"] is True and single["app_factory"] is False
    assert facts_of_files({"app.py": "import flask\n"})["async"] is False
    assert facts_of_files({"app.py": "async def f():\n    pass\n"})["async"] is True


# --------------------------------------------------------------------------------------------
# skips, validation, io
# --------------------------------------------------------------------------------------------

def test_entries_without_adapter_verifier_or_fixture_are_skipped_with_a_reason(committed, monkeypatch):
    monkeypatch.setattr(bm, "adapter_registered", lambda framework: framework != "aiohttp")
    runnable, skipped = committed.runnable()
    assert skipped and all(s.reason == "no aiohttp adapter is registered" for s in skipped)
    assert not any(r.framework == "aiohttp" for r in runnable)
    assert {s.repo_id for s in skipped} == {r.id for r in committed.repos if r.framework == "aiohttp"}

    monkeypatch.setattr(bm, "adapter_registered", lambda framework: True)
    monkeypatch.setattr(bm, "verifier_registered", lambda family: family != "code-injection")
    runnable, skipped = committed.runnable("holdout")
    assert skipped and all("family verifier" in s.reason for s in skipped)
    assert all(committed.repo(s.repo_id).family == "code-injection" for s in skipped)

    monkeypatch.setattr(bm, "verifier_registered", lambda family: True)
    ghost = Benchmark(seed=committed.seed, holdout_percent=committed.holdout_percent, attempt_budget=2,
                      fix_attempt_budget=2, repos=[RepoSpec.from_dict(dict(committed.repos[0].to_dict(),
                                                                          fixture="flask/not_a_fixture"))],
                      manifest=committed.manifest, fixtures_dir=FIXTURES)
    _, skipped = ghost.runnable()
    assert [s.reason for s in skipped] == ["fixture flask/not_a_fixture is not present"]


def mutated(document, fn):
    doc = copy.deepcopy(document)
    fn(doc)
    return validate_document(doc)


def test_validation_rejects_every_kind_of_corruption(committed):
    doc = committed.to_dict()
    assert validate_document(doc) == []
    assert validate_document([]) == ["benchmark must be a JSON object"]
    assert mutated(doc, lambda d: d.update(extra=1))
    assert mutated(doc, lambda d: d.update(schema_version=9))
    assert mutated(doc, lambda d: d.update(holdout_percent=0))
    assert mutated(doc, lambda d: d.update(seed="Not A Token"))
    assert mutated(doc, lambda d: d.update(attempt_budget=0))
    assert mutated(doc, lambda d: d.update(repositories=[]))
    assert mutated(doc, lambda d: d["repositories"][0].update(label="maybe"))
    assert mutated(doc, lambda d: d["repositories"][0].update(framework="rails"))
    assert mutated(doc, lambda d: d["repositories"][0].update(lift="magic"))
    assert mutated(doc, lambda d: d["repositories"][0].update(family="not-a-class"))
    assert mutated(doc, lambda d: d["repositories"].append(dict(d["repositories"][0])))      # duplicate id

    def flip_partition(d):
        spec = d["repositories"][0]
        spec["partition"] = "holdout" if spec["partition"] == "train" else "train"

    assert any("partition" in e for e in mutated(doc, flip_partition))

    def negative_with_proof(d):
        spec = next(r for r in d["repositories"] if r["label"] == "negative")
        spec["expected"] = {"static_candidates": 1, "verified": 1, "fix_proven": 0}

    assert any("negative repository" in e for e in mutated(doc, negative_with_proof))

    def positive_without_proof(d):
        spec = next(r for r in d["repositories"] if r["label"] == "positive")
        spec["expected"] = {"static_candidates": 1, "verified": 0, "fix_proven": 0}

    assert any("positive repository" in e for e in mutated(doc, positive_without_proof))

    def lift_on_negative(d):
        next(r for r in d["repositories"] if r["label"] == "negative")["lift"] = "exploit"

    assert any("lift shape" in e for e in mutated(doc, lift_on_negative))
    assert any("different number" in e or "no regression-manifest case" in e
               for e in mutated(doc, lambda d: d["repositories"].pop()))


def test_load_and_save_round_trip_and_refuse_garbage(committed, tmp_path):
    target = save_benchmark(committed, tmp_path / "b.json")
    assert load_benchmark(target).to_dict() == committed.to_dict()
    assert target.read_text(encoding="utf-8").endswith("\n")
    assert save_benchmark(committed, tmp_path / "c.json").read_bytes() == target.read_bytes()   # deterministic
    with pytest.raises(BenchmarkError, match="not readable"):
        load_benchmark(tmp_path / "missing.json")
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(BenchmarkError, match="not valid JSON"):
        load_benchmark(tmp_path / "bad.json")
    (tmp_path / "wrong.json").write_text(json.dumps({"kind": "nope"}), encoding="utf-8")
    with pytest.raises(BenchmarkError, match="invalid benchmark"):
        load_benchmark(tmp_path / "wrong.json")
    with pytest.raises(BenchmarkError, match="refusing to write"):
        corrupted = load_benchmark(target)
        corrupted.seed = "Bad Seed"
        save_benchmark(corrupted, tmp_path / "d.json")


def test_choose_seed_is_structural_deterministic_and_can_fail(committed):
    specs = catalog_specs()
    seed = choose_seed(specs)
    assert seed == choose_seed(specs) == committed.seed
    assert split_problems(specs, seed, bm.DEFAULT_HOLDOUT_PERCENT) == []
    with pytest.raises(BenchmarkError, match="no salt"):
        choose_seed(specs[:3], limit=5)                                   # three repositories cannot satisfy it
    problems = split_problems(specs, "definitely-not-a-good-salt", bm.DEFAULT_HOLDOUT_PERCENT, min_holdout_positive=99)
    assert any("too few positive" in p for p in problems)


def test_build_benchmark_records_derivations_as_tokens_only(committed):
    specs = catalog_specs()
    train = [s for s in committed.repos if s.partition == "train"][:2]
    bench = build_benchmark(specs, seed=committed.seed, derived_from={"0123456789abcdef": [s.id for s in train]})
    tokens = bench.manifest.derived_from["0123456789abcdef"]
    assert tokens == sorted(s.repository_token for s in train)
    assert all(train_id not in json.dumps(bench.manifest.to_dict()) for train_id in (s.id for s in train))
    assert bench.derived_repository_ids("0123456789abcdef") == sorted(s.id for s in train) or \
        set(bench.derived_repository_ids("0123456789abcdef")) == {s.id for s in train}


def test_cli_prints_a_summary_and_regenerates_the_manifest(committed, tmp_path, capsys):
    assert bm.main(["--path", str(default_benchmark_path())]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["repositories"] == len(committed.repos) and summary["partitions"]["holdout"]
    target = tmp_path / "regenerated.json"
    assert bm.main(["--path", str(target), "--write"]) == 0
    capsys.readouterr()
    again = load_benchmark(target)
    assert [r.id for r in again.repos] == [r.id for r in committed.repos]
    assert {r.id: r.partition for r in again.repos} == {r.id: r.partition for r in committed.repos}
    (tmp_path / "broken.json").write_text("{}", encoding="utf-8")
    assert bm.main(["--path", str(tmp_path / "broken.json")]) == 1
