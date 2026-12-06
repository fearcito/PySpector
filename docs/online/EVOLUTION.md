# Recipe evolution: experiment, benchmark and the seeded corpus

This document explains how the packaged recipe corpus (`src/pyspector/corpus`) was derived, what it is measured
against, what "stable" means for it and where the evidence stops. Contract: `ARCHITECTURE.md` section 7. Code:
`pyspector.evolve.{benchmark,experiment,seed}`; data: `corpus/regressions/benchmark.json` (the repository root, not
packaged) and `src/pyspector/corpus/**`.

PLAN criteria this serves: *an independent holdout demonstrates improvement over baseline*, *no private run data
enters the public corpus*, *stable recipes do not regress the upstream PySpector test suite*.

## 1. The experiment harness (`pyspector.evolve.experiment`)

Five configurations run the same `scan -> verify -> fix` pipeline on the same repositories:

| id | recipes |
|---|---|
| A | none (the baseline: native strategies and operators) |
| B | exploit recipes only |
| C | fix recipes only |
| D | exploit and fix recipes |
| E | all kinds, including detection recipes (extra ruleset entries) |

* **Identical checkouts, fresh copies.** Every (repository, configuration) run materialises a new byte-identical
  temporary copy (`Benchmark.materialize`); nothing is shared between runs.
* **Alternated order.** Configurations run forward on even repository indices and reversed on odd ones, so cache
  and build effects are spread over the configurations. The first execution of a repository is reported **cold**,
  later ones **warm**; the metrics carry cold and warm durations separately.
* **One bounded attempt budget per finding**, shared by all configurations: at most `attempt_budget` exploit plans
  (`verify.planning.merge_plans`: hinted plans first, one slot always kept for the first native plan) and
  `fix_attempt_budget` fix attempts (`BoundedFixEngine`, recipes first, first native attempt kept). A recipe can
  therefore only *reorder or parameterise* attempts inside the budget; it cannot add attempts. The benchmark
  default is 2 and 2.
* **Repository-level split.** `train` repositories may be used to derive recipes, `holdout` repositories are only
  ever measured. A recipe never measures a repository it was derived from (`EngineRecipeBook` excludes it,
  `regressions.check_leakage` is an acceptance rule).

Metrics (per configuration, per scope `all` / `train` / `holdout`): static candidates and static recall,
deterministic sink-hit rate, verified exploit rate, time to first verified exploit, deterministic fix
materialisation rate, proven fixes per verified exploit, time to first proven fix, verified exploits per hour,
proven fixes per hour, Docker-minutes per result (0 for the local runtime, measured for Docker), p50/p95 duration
(cold and warm separately), timeout rate, operational (startup) failure rate, benign-control regressions,
false-positive publications, incorrect fixes attached, contribution by recipe and by independent repository shape.

Acceptance rules (`evaluate_acceptance`; every rule has its own pass/fail and detail):

| rule | passes when |
|---|---|
| `measured` | baseline runs exist |
| `operational` | no configuration failed operationally on every repository |
| `false-positive-publications` | no verified exploit exceeds what the repository's label allows (negative: none) |
| `incorrect-published-fixes` | no proven fix beyond the expectation, no "proven" fix whose proof is incomplete |
| `benign-control-regressions` | no fix broke a benign control or the project's tests |
| `static-recall` | no configuration finds fewer expected static candidates than A |
| `holdout-coverage` | (strict) enough positive and negative holdout repositories were measured |
| `holdout-yield-lift` | the comparison configuration (E, else D, C, B) verifies more and/or proves more fixes than A on the **holdout**, loses nothing anywhere and improves enough repositories |
| `runtime-lift` | the extra runtime produced extra results at a bounded price (seconds per extra result) |
| `regressions` | nothing A verified/proved/detected is lost; otherwise each regression names the responsible recipes and a quarantine is proposed |
| `leakage` | no recipe measured a repository it was derived from |

An empty corpus makes B-E identical to A, so the lift rules fail: the gate cannot be passed by doing nothing.

```
python -m pyspector.evolve.experiment --partition holdout --out OUT     # all configurations, JSON + markdown
python -m pyspector.evolve.experiment --gate                           # holdout_gate(); exit 1 on failure
```

`holdout_gate(corpus_dir=None, manifest=None, strict=True)` is what `scripts/release/gates.py` calls. It runs A-E on
the **holdout** with the **stable** recipes of the corpus (candidates never participate) and returns
`{'passed', 'reasons', 'metrics'}`. It fails - never fakes - when the benchmark is unreadable or too small, the
corpus does not load cleanly, the requested runtime is unavailable (the local runtime needs
`PYSPECTOR_DISPOSABLE=1`), a rule is violated, or no lift can be demonstrated.

## 2. The benchmark (`pyspector.evolve.benchmark`, `corpus/regressions/benchmark.json`)

Fifty repositories across Flask, FastAPI, Django and aiohttp: bundled fixtures (`tests/fixtures/apps/**`) and small
*generated* shape applications (`gen_*`, deterministic text produced by `benchmark.generated_files`). Every entry has
an id, framework, vulnerability class (family), structural shape token, label (positive or negative), expected
outcomes (`static_candidates >= verified >= fix_proven`; a negative repository expects zero verified and zero
proven), vocabulary shapes (entry/flow/source) and its design intent `lift`:

* `exploit` - the native planner cannot reach the sink at any budget: the handler base64-decodes the request value
  before a shell sink (`gen_b64_*`: query/JSON transport, single file / application factory / blueprint-router /
  sub-application layouts, all four frameworks);
* `fix` - the native operator refuses under its automatic parameters but an explicit typed parameter is safe:
  `eval()` of a request value without usage evidence (`gen_eval_data`: `parser=literal` fixes it) and `getattr()`
  over a namespace made of request data (`gen_attr_ns` and two bundled fixtures: `policy=public-names`);
* `""` (a **control**) - the native pipeline already handles it; recipes must not change the outcome. Controls
  include safe variants (shell-quoted, allowlisted, checked) and unrelated classes.

`lift` is design metadata only; it is never consulted while measuring. Outcomes are measured, and a recipe that
does not lift (or regresses) shows exactly that.

**The split is by repository** (`regressions.partition_of`, a salted hash). The salt is chosen by
`benchmark.choose_seed` from *structural* criteria only (never from outcomes): holdout share about 40%, enough
positive and negative holdout repositories, every framework positive on both sides, and for every group
(`class/source kind`) with at least three lift repositories: lift repositories of at least two frameworks and a
negative repository in train, and one lift repository in the holdout. The manifest embeds a
`regressions.RegressionManifest` (one schema-validated case per repository, vocabulary tokens only) and the
`derived_from` record (recipe id -> repository **tokens**).

**Manifest driven, robust to scanner changes.** An entry whose adapter or family verifier is not registered, or whose
fixture is missing, is skipped *and the skip is recorded* (`Benchmark.runnable`, `ExperimentResult.skipped`). All
acceptance comparisons are relative to configuration A (static recall is "not below the baseline", the lift is "more
than A"), so a scanner that gains or loses findings on a repository changes all configurations alike. The bundled
aiohttp/Starlette/DRF fixtures are deliberately not part of the benchmark; aiohttp is represented by generated
single-sink applications only.

Fixtures are normalised in one fixed way (`ping` -> `echo`: every sandbox has `echo`). The manifest contains no
payloads, canaries, responses, paths or finding ids; a unit test pins this.

Regenerate after editing the catalog: `python -m pyspector.evolve.benchmark --write` (keeps the salt while it still
meets the criteria and keeps the recorded derivations; a unit test regenerates the file and compares).

## 3. Seeding the corpus (`pyspector.evolve.seed`)

```
PYSPECTOR_DISPOSABLE=1 python -m pyspector.evolve.seed --runtime local            # dry run, prints the report
PYSPECTOR_DISPOSABLE=1 python -m pyspector.evolve.seed --runtime local --write    # also writes corpus + derivation
PYSPECTOR_DISPOSABLE=1 python -m pyspector.evolve.seed --runtime local --jobs 3 --work-dir DIR --write
PYSPECTOR_DISPOSABLE=1 python -m pyspector.evolve.seed --runtime local --work-dir DIR --resume --write
python -m pyspector.evolve.seed --help
```

`--jobs N` measures N repositories in parallel (holdout run and gate; a broken worker pool is recovered by measuring the
affected repositories again in-process and the report says so). With `--work-dir` the scratch corpus and the derivation
record (`state.json`) are kept, and `--resume` skips derivation and promotion and runs only the gate and the write.
A full run takes about half an hour on a laptop with the local runtime.

A maintainer command, deterministic and re-runnable: same benchmark and engine give the same recipes (canonical ids);
event durations are zeroed before they reach the persisted aggregates; writing is idempotent and never deletes recipes
it did not derive. Nothing is written unless every written recipe passed all gates *and* `holdout_gate()` passes on
the resulting corpus.

How recipes are derived (the production lifecycle, driven by the benchmark instead of by `pyspector online`):

1. **Baseline** - every TRAIN positive repository is run with configuration A under the benchmark's attempt budget.
2. **Exploration** - findings the baseline did not verify are re-run with a library of allowlisted exploit-operator
   combinations (`EXPLORATION_OPERATORS`) under a budget large enough to try each; findings the baseline verified
   but could not fix are re-run once per single-parameter variant (enum values, flipped booleans) of the operators
   that handle the family. **Only findings an exploration improved are evidence**: a recipe that merely restates the
   native strategy is never derived. The recipe is derived from what *actually verified / proved* (the winning plan's
   operators, the proven fix's operator and parameters), not from the library.
3. **Anonymise and cluster** (`anonymize.anonymize_runs`): structure only, vocabulary tokens, canonical id, privacy
   lint and the anonymiser's private-term leak check. The anonymiser's vocabulary does not list the *declared*
   parameter tokens of the fix operators (`parser=literal`), which would drop every such fix recipe as a leak, so
   `seed.extend_anonymizer_vocabulary` adds exactly the registry's declared names and enum values.
4. **Framework anti-unification** (`generalize_frameworks`): when the same recipe content was derived on at least two
   frameworks the `framework` restriction is dropped (the evidence supports a framework-independent recipe);
   otherwise it stays framework-specific.
5. **Negative trials** - the candidates run (as executable hints, whatever their maturity) on the negative TRAIN
   repositories. A recipe that matched a finding there and published nothing yields an *observed* negative fixture; a
   verified exploit or proven fix there is a false publication that quarantines the recipe.
6. **Stage, peer review, promote** (`promote.stage_candidates`, `peer_review.review`, `promote.promote`): fixtures are
   recorded observations bound to the recipe's SHA-256 (a positive from the derivation run, a negative from the
   trial). Round 1 takes a recipe from guidance to **candidate** (one level per round).
7. **Holdout measurement** - configurations A and D run on the HOLDOUT repositories with the candidates enabled
   (`include_candidates`, a trusted run). Recipes that won a verification or fix there are holdout passes;
   recipes consulted for a finding A verified/proved but D lost are regressions; a recipe consulted on a negative
   repository whose finding D verified is a published false positive.
8. **Round 2** takes a candidate to **stable** only if: the governance gates hold (schema, privacy, constraints,
   positive and negative fixtures, bound peer review, positive proof, >= 2 independent repository shapes, a
   holdout pass, no regression of an existing stable recipe, no false match) **and** the derivation itself rests on
   at least two independent shapes from different *train* repositories (`seed.train_shapes`; the governance gate
   alone would also count the holdout repository).
9. **Gate and write** - `holdout_gate()` runs A-E with the stable subset; only then are the stable recipes written
   (`save_recipe`: schema, privacy and canonical-id validated) with the derivation recorded in the benchmark manifest.

**What "stable" means here.** A stable recipe was derived from at least two independent repository shapes of the
TRAIN partition, has an observed positive and an observed negative fixture bound to its content hash, a peer-review
attestation bound to the same hash, passed on a holdout repository it was not derived from, caused no regression and
no false publication there, and the whole stable subset passed the release gate (lift over A on the holdout, zero
false positives, zero incorrect fixes). Maturity is *calculated* from the persisted evidence at load time
(`governance.compute_maturity`); a recipe cannot claim more than it earned, and editing one drops its review binding.
`tests/unit/test_corpus_acceptance.py` pins all of this for the packaged corpus.

## 4. The seeded corpus and what it demonstrates

Three recipes, all `stable`, derived from the TRAIN repositories (ids are canonical content hashes; the
derivations are recorded as repository tokens in `corpus/regressions/benchmark.json`):

| id | kind | content | derived from | holdout passes |
|---|---|---|---|---|
| `159ff6b4a4f61707` | exploit | class `command-injection`, sink `os-system`, `http-query` / `query-field` / `concat`, any framework: operators `encode-as-base64` + `select-oracle-family` (canary-file) | 7 train repositories, 11 independent shapes counting the holdout, four frameworks | 4 |
| `0e8f17decf567ab2` | fix | class `code-injection`, sink `eval`, `http-query` / `direct`, any framework: `safe-parse-instead-of-eval` with `parser=literal` | 3 train repositories (Flask, Django, aiohttp) | 1 |
| `d1932ca5ed7b751d` | fix | class `dynamic-attribute`, sink `getattr`, `http-query` / `direct`, any framework: `dynamic-attribute-allowlist` with `policy=public-names` | 4 train repositories (Flask, FastAPI) | 3 |

No detection recipe was derived (nothing in the benchmark exposes a *static* capability gap), so a default scan with
the seeded corpus compiles the empty ruleset fragment and is byte-identical to a scan without recipes;
`tests/unit/test_corpus_acceptance.py` pins this on the Rust regression fixtures and would require any stable
detection recipe to be documented here.

Measured on the 19 HOLDOUT repositories (15 positive, 4 negative; local runtime, attempt budget 2 / 2; the
`holdout_gate()` run of the seeding command, `experiment.json`):

| metric | A (none) | B (exploit) | C (fix) | D (both) | E (all) |
|---|---|---|---|---|---|
| verified exploits | 9 | 13 | 9 | 13 | 13 |
| proven fixes | 5 | 5 | 8 | 8 | 8 |
| verified exploit rate (of causal candidates) | 0.45 | 0.65 | 0.45 | 0.65 | 0.65 |
| deterministic sink-hit rate | 0.55 | - | - | 0.90 | - |
| static recall | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| published false positives / incorrect fixes / benign-control regressions | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| duration p50 / p95 (s) | 3.2 / 8.2 | 4.1 / 8.7 | 3.8 / 12.2 | 5.9 / 13.0 | 6.0 / 11.8 |
| Docker minutes | 0 | 0 | 0 | 0 | 0 |

Every acceptance rule passed: configuration E verified 9 -> 13 exploits and proved 5 -> 8 fixes, improved seven
repositories (the exploit recipe on Flask, FastAPI, Django and aiohttp base64 shapes, the `eval` fix recipe on the
FastAPI repository, the attribute fix recipe on the Django and aiohttp repositories) and made none worse; the 7
extra results cost 36.7 s of extra runtime (5.2 s each). The recipes' lift is attributed per recipe
(`contributions.by_recipe`: 12 enabled verifications for the exploit recipe across B/D/E, 3 and 6 enabled fixes for
the two fix recipes across C/D/E) and per repository shape (`by_shape`).

What did **not** lift, honestly: the two base64-in-JSON holdout repositories (`gen_b64_json`) are unchanged - no JSON
shape is in the train partition, so no recipe was derived for them - and a verified base64 exploit is not turned
into a proven fix (an engine limitation, section 5). The controls (native pipeline already works) and the negative
repositories are untouched by every configuration.


## 5. Honest limits of a synthetic benchmark

* The benchmark is **synthetic**. Its repositories are small fixtures and generated applications designed to
  exercise shapes the native engine does not handle. A lift here demonstrates that the recipe machinery works end to
  end - hints reorder and parameterise real engine attempts, fix recipes select operator parameters - and that
  recipes do not regress the controls; it does **not** estimate a lift on arbitrary open-source repositories.
  Production holdouts come from `pyspector online` (`ONLINE.md`): real repositories, partitioned by the controller's
  own manifest, measured with the same harness.
* The holdout that decides promotion to *stable* is the same holdout `holdout_gate()` measures: the gate confirms
  non-regression and lift on data that already informed the promotion, deterministically. It is not an unbiased
  estimate; production runs provide fresh holdouts.
* Recipes apply by class, sink family, source kind, entry/flow shape (and framework when derived on one framework).
  A recipe cannot see *why* the native engine fails on a repository, so an exploit recipe costs one attempt on every
  matching finding; with a budget of two the native fallback keeps its slot, which is why the controls are part of
  the benchmark and why a regression would quarantine a recipe.
* **Engine limitation (not changed here):** the fix proof sandwich replays the exploit with re-minted canaries,
  which cannot be re-bound inside a *base64-encoded* request value, so a verified exploit that needed
  `encode-as-base64` is not turned into a proven fix (`reproduce-original` fails). The benchmark therefore expects
  no proven fix on the `gen_b64_*` repositories; the lift there is exploit-only.
* The anonymiser's vocabulary lacks the fix operators' declared parameter tokens (see step 3); seeding extends it at
  run time instead of changing `anonymize.py`. Likewise the injected helper text of a fix diff contains ordinary
  English words that are substrings of vocabulary tokens (`listed` in `value-is-allowlisted`) and would drop a fix
  recipe as a private-term leak, so the anonymiser is handed a neutral diff and the *repository's own source* as the
  private facts instead (`seed._without_diff`).
* **Wiring bug found by seeding (fixed):** while the packaged corpus was empty nothing exercised the path from a
  stored recipe to the verification engine; with the first stable exploit recipe every default
  `pyspector scan --verify` crashed in the engine (`ExploitHint` has no `priority`). The engine's hint intake now
  converts corpus hints (`verify.planning.as_strategy_hint`, which `usable_hints` applies; the experiment's
  `EngineRecipeBook` uses the same function), and `test_corpus_acceptance.py` pins the default wiring.
* Framework anti-unification is a judgement made from evidence on two frameworks; the holdout covers the frameworks
  and layouts the recipe never saw in train, but four frameworks are not "all frameworks".
* aiohttp findings depend on the Rust core's request-source coverage; the benchmark only uses generated aiohttp
  sinks the scanner currently models, and the comparisons are relative so that a scanner change moves all
  configurations together.
* Timing numbers are wall-clock on the machine that ran them; the `runtime-lift` rule bounds seconds per extra
  result generously and is not a performance claim.

## 6. Maintenance

* Add a benchmark repository: add a catalog row (and, for a generated shape, a generator) to `benchmark.py`,
  regenerate with `python -m pyspector.evolve.benchmark --write`, run the unit tests, re-derive with the seed
  command and commit corpus + manifest together.
* Tests: `tests/unit/test_evolve_{experiment,benchmark,seed}.py` (metric math with a fake runner, acceptance rules,
  split and leakage, alternation, promotion gates against the real governance), `tests/integration/
  test_experiment_mini.py` (a mini benchmark through the real engine, configurations A and D),
  `tests/unit/test_corpus_acceptance.py` (the packaged corpus).
