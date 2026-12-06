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
| B3 | family verifiers: code, ssti, fmt, attribute, path, fileops, dynamic_import, deserialization, sql, orm, password, log, ssrf, redirect (done); xss (in progress) | 2 | in progress |
| B4 | fix operators for all families (see ARCHITECTURE 6.2) | 3 | todo |
| I1 | CLI: `scan --verify --fix`, JSON v2 report, v1 compat tests, verify/pipeline.py, Flask e2e (local + docker) | 5 | done |
| I2a | evolve: attestation, peer review, anonymize, promote, guarded recipe-only push, scheduling, regression manifests, `recipes` click group (not yet registered) | 4 | done |
| I2b | evolve: experiment harness (configs A-E, metrics, holdout_gate), seeded corpus demonstrating holdout lift | 4 | todo |
| I3 | online controller/pipeline/cli | 5 | todo |
| R | adversarial review, acceptance tests, docs, final full run | all | todo |

Shared names (must match across WPs): see ARCHITECTURE.md; family verifier ids = module names in
`verify/families/`; fix operator ids = kebab-case ids registered by `fix/operators/*`.
