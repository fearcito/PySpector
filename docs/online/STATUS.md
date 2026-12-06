# PySpector Online - implementation status

Tracks `PLAN.txt` -> work packages (WP). Contract: `ARCHITECTURE.md`. Update this file at every commit so
a resumed session can continue without re-deriving state.

Dev environment (not committed): a venv with the editable install, e.g.
`python3 -m venv V && V/bin/pip install -U pip setuptools wheel setuptools-rust && V/bin/pip install click toml
requests sarif-om jinja2 textual watchdog pytest beautifulsoup4 libcst jsonschema pyyaml flask fastapi starlette
uvicorn django djangorestframework aiohttp httpx && V/bin/pip install -e . --no-build-isolation`
(~30 s Rust build). Baseline `pytest tests/unit`: 339 passed.

| WP | Scope | Plan section | State |
|---|---|---|---|
| W0 | contract, spine models (`findings/model.py`, `verify/models.py`, `fix/models.py`), `telemetry.py`, packaging metadata | all | done |
| F1 | findings: `identity`, rule catalog (every rule + taint sink), `enrich`, JSON schemas | 1 | done |
| F2 | Rust core: AST end spans, `Issue.semantic_json`, source/sink/trace/route/auth/inputs/flow shape | 1 | done |
| F3 | evolve: recipe schema v2, canonical ids, corpus loader, privacy lint, maturity/governance | 4 | done |
| F4a (V1a) | verify sandbox (local + docker), oracle server/client | 2 | done |
| F4b (V1b) | verify instrumentation (LibCST call-site wrapper, probe runtime), canaries, browser oracle | 2 | done |
| F4c | verify adapters: base/detect/common + flask | 2 | done |
| F4d | verify options, family-verifier base, command-injection verifier | 2 | done |
| F5 | fix: registry, shell-free operator, engine, proof sandwich, test runner | 3 | done |
| F6 | release workflow, standalone binary, SBOM/provenance, `pyspector_v3.yml` | 5 | done |
| F7 | online substrate: state, durable queue, discovery, preflight, estimate, resources | 2/5 | done |
| B1 | verify engine + exploit-recipe operators + Flask/command e2e | 2 | done |
| B2 | adapters: fastapi, django (+DRF), aiohttp | 2 | done (note: the Rust core models no aiohttp request sources yet -> see F2b) |
| B3 | family verifiers: all 16 verifier ids (command, code, ssti, fmt, attribute, path, fileops, dynamic_import, deserialization, sql, orm, password, log, ssrf, redirect, xss) | 2 | done |
| B4 | fix operators: shell-free, template, eval_safe, format_values, escape, sql_param, orm_allowlist, password_hash, log_normalize, ssrf_policy, redirect_policy (done); path_confine, import_allowlist, attr_allowlist, deserialize (B4c: files exist UNCOMMITTED in the tree, agent was interrupted - run its tests, finish, commit) | 3 | in progress |
| I1 | CLI: `scan --verify --fix`, JSON v2 report, v1 compat tests, verify/pipeline.py, Flask e2e (local + docker) | 5 | done |
| I2a | evolve: attestation, peer review, anonymize, promote, guarded recipe-only push, scheduling, regression manifests, `recipes` click group (not yet registered) | 4 | done |
| I2b | evolve: experiment harness (configs A-E, metrics, holdout_gate), benchmark, seeded corpus demonstrating holdout lift | 4 | in progress (agent interrupted; partial files uncommitted under src/pyspector/evolve/ and src/pyspector/corpus/ - verify before committing) |
| I3 | online controller/pipeline/cli (`pyspector online`), cli.py registration of `online` + `recipes`, docs/online/ONLINE.md | 5 | in progress (agent interrupted; partial files uncommitted under src/pyspector/online/ - verify before committing) |
| R | adversarial review, acceptance tests, docs, final full run | all | todo |

Shared names (must match across WPs): see ARCHITECTURE.md; family verifier ids = module names in
`verify/families/`; fix operator ids = kebab-case ids registered by `fix/operators/*`.

## Resume notes (written when the usage limit interrupted the run)

Committed on `satori-online`: scaffold + contract, findings, sandbox/oracle, instrumentation, Rust semantics,
adapters (flask, fastapi, django, aiohttp), engine, 16 family verifiers, fix substrate + 11 operators, CLI/JSON v2
pipeline, recipe promotion machinery, release automation, evolve foundation, online substrate.

Uncommitted in the working tree (agents were interrupted - review, run tests, then commit): B4c operators
(`fix/operators/{path_confine,import_allowlist,attr_allowlist,deserialize}.py` + `tests/fixtures/apps/flask/fix_{path,import,attr,deser}_*`
+ tests), I3 (`src/pyspector/online/{cli,controller,pipeline,report}.py`, cli.py registration), I2b
(`src/pyspector/evolve/{experiment,benchmark,seed}.py`, `corpus/regressions/benchmark.json`, seeded `src/pyspector/corpus/**`).

Still to do:
1. F2b - Rust/rules request-source coverage (Rust owner only): aiohttp request sources and handler seeding are NOT modelled
   (run_scan finds nothing on aiohttp apps), also Starlette `request.query_params/path_params`, Django `COOKIES/META/FILES/body`,
   DRF `request.data/query_params`, Flask `values/files/cookies/headers/get_json()/get_data()`. Discipline: the old issue set must
   stay a SUBSET of the new one (76-combination regression), additions must start at the new sources and be reviewed for false positives.
2. Finish/verify B4c, I3, I2b; register `recipes` + `online` commands in cli.py; `holdout_gate()` must exist for strict release gates.
3. Acceptance suite `tests/acceptance/` mapping each PLAN criterion (ARCHITECTURE section 11) to automated checks; README/USER_GUIDE docs;
   reconcile ARCHITECTURE.md with reality (operator ids/params, additive semantic keys).
4. Known follow-ups from agent reports: XSS under Docker needs the browser inside the sandbox network (reports browser-unreachable -> inconclusive);
   `fix/cstutil` public from-import helper + blank-line bug at file top; shell_free should map a missing binary to status 127 like the shell;
   ssrf-destination-policy has a DNS-rebinding window (documented); Linux x86-64 binary + release workflows are untested on GitHub Actions.
5. Adversarial review pass (false verification, sandbox leakage, privacy, JSON compat, release/playbook).
