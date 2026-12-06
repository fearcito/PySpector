# PySpector Online - architecture contract

Implements `PLAN.txt` ("PySpector Online: deterministic exploitation, fixing, and evolution") on the
long-lived `satori-online` branch.  This document is the **contract every contributor builds
against**: package map, seams, vocabularies, invariants, conventions and the acceptance matrix.
Where code exists (`findings/model.py`, `verify/models.py`, `fix/models.py`, `telemetry.py`) the code
is authoritative; this document explains intent.  Reference architecture (read-only, do not modify):
`/Users/fear/repos/JSSpector` (Rust; its Python governance/online scripts under `scripts/online` and
`scripts/evolution` are directly adaptable) and `/Users/fear/repos/satori/playbooks`.

## 1. Invariants (never violate)

1. **Deterministic.** No LLM at runtime. Recipes never execute arbitrary code: they *select and
   parameterise* compiled, allowlisted operators.
2. **Additive.** Existing PySpector behaviour, CLI flags and every v1 JSON field stay unchanged.
   `main` stays upstream-compatible; new code lives in new subpackages; edits to existing files are
   minimal and additive.
3. **`verified` means causal proof**: the malicious input produces the expected effect **and** the
   negative control does not **and** the planned sink is observed at the planned file/line with this
   run's canary in the dangerous argument. HTTP 4xx/5xx alone is never proof. Infrastructure
   uncertainty (build/start/health/timeouts) is `inconclusive`, never a security result.
   `VerificationResult.proof_errors()` is the single implementation of this rule.
4. **A fix is `proven` only after the full proof sandwich** (`fix.models.PROOF_SANDWICH_STEPS`).
   If the behavioural contract cannot be inferred safely: report the verified vulnerability, outcome
   `no-safe-fix`, never invent a fix.
5. **Untrusted repository code runs only inside an isolation boundary**: Docker by default (no host
   secrets, no Docker socket, caps dropped, CPU/mem/pids limited, offline runtime, controlled
   internal oracle network). `--local` is allowed only in an already disposable environment
   (`PYSPECTOR_DISPOSABLE=1` or `/.dockerenv`) - otherwise refuse. Discovery of routes/entrypoints
   is **static** (never executes repo code on the host).
6. **Privacy.** Repository names, paths, routes, payloads, credentials, responses, canaries and
   customer code are private run evidence and never enter recipes or the public corpus.
7. **Safety of automation.** Scanner code and compiled operators are human-reviewed and cannot
   self-modify. Automated pushes are limited to validated recipe data under
   `src/pyspector/corpus/**` on `satori-online`, with branch lease + promotion attestation.
8. **No network side effects in tests.** Never call the GitHub API or any external service from
   tests; never push. Docker: only create resources named `pyspector-*`, always clean them up, never
   `docker system prune`, never touch containers/images you did not create (the machine runs other
   jobs). Servers bind ephemeral ports (port 0).
9. **Python 3.9-compatible syntax** in all `src/` code (`from __future__ import annotations`; no
   `match`, no `X | Y` at runtime, no `slots=True`/`kw_only`, no `tomllib` - use the `toml`
   package). The probe runtime shipped into target sandboxes is stdlib-only and Python 3.8+.
10. Windows must still be able to *import* every module (guard `fcntl`, `resource`, `os.fork`...).

## 2. Package map and ownership

```
src/pyspector/
  telemetry.py                 EventLog (JSONL events + phase timing)                     [done]
  findings/                    "driveable findings" (Python side)
    model.py                   dataclasses + vocabularies                                  [done]
    identity.py                stable semantic finding_id + normalisation (golden vectors)
    catalog.py                 rule catalog loader/classifier (data: rules/rule-catalog.toml)
    enrich.py                  Issue(+semantic_json) -> FindingDescriptor; fallbacks
  schemas/                     finding-v2, report-v2, recipe-{detection,exploit,fix}-v2, attestation-v1
  verify/
    models.py                  plan/result models + proof_errors()                          [done]
    options.py                 VerifyOptions
    engine.py                  VerificationEngine (adapter -> sandbox -> plan -> oracle -> verdict)
    recipes_runtime.py         exploit-recipe operators (route/sibling/encoding/payload/oracle selection)
    adapters/                  base.py detect.py common.py flask.py fastapi.py django.py aiohttp.py
    sandbox/                   base.py local.py docker.py network.py image.py copytree.py limits.py
    instrument/                callsite.py (LibCST wrapper of the planned call), _probe_runtime.py
                               (stdlib-only, shipped into sandboxes), sitecustomize template, events.py
    oracle/                    server.py (stdlib HTTP oracle), client.py (in-network driver),
                               browser.py (Playwright XSS oracle), canary.py
    families/                  base.py + command.py code.py ssti.py deserialization.py dynamic_import.py
                               sql.py orm.py path.py fileops.py ssrf.py redirect.py xss.py log.py
                               attribute.py fmt.py password.py   (auto-discovered, one module each)
  fix/
    models.py                  FixResult + sandwich steps                                    [done]
    registry.py                allowlisted operator registry (auto-discovery of fix/operators/*)
    operators/                 base.py + one module per operator family (see 6.2)
    engine.py proof.py contract.py tests_runner.py treecopy.py
  evolve/
    schema.py canonical.py     recipe v2 validation, canonical content-derived ids
    corpus.py                  load/index/save the three corpora (+ detection -> ruleset fragments)
    privacy.py                 privacy lint
    governance.py              maturity computation, promotion gates, quarantine
    attestation.py             SHA-bound promotion attestation + branch lease
    peer_review.py             deterministic peer review (applicability/abstraction/privacy/preconditions/proof)
    anonymize.py promote.py    evidence -> anonymous candidate recipes; stage/review/promote/commit/push
    scheduling.py stats.py     smoothed-rate expected-utility ranking; outcome event aggregation
    regressions.py experiment.py   regression manifests + train/holdout split; configs A-E + metrics
  online/
    cli.py controller.py pipeline.py discover.py github.py queue.py state.py
    preflight.py estimate.py resources.py report.py
  corpus/                      packaged recipe corpora (detection-recipes/ exploit-recipes/ fix-recipes/)
  rules/rule-catalog.toml      per-rule family/classification/verifier (every rule + taint sink)
corpus/regressions/            private-style regression manifests (NOT packaged)
tests/unit/test_<area>_*.py    flat (pytest). tests/integration/ (docker/browser gated)
tests/fixtures/apps/<framework>/<name>/   fixture apps (see 10)
scripts/release/ packaging/ .github/workflows/ satori/playbooks/code/python/pyspector_v3.yml
```

**Auto-discovery rule:** registries (`families/`, `fix/operators/`, `adapters/`) discover modules
with `pkgutil.iter_modules` + a module-level `register()`/class attribute. **Never edit a shared
registry file to add a module** - add a new file. Shared files (`cli.py`, `reporting.py`, `setup.py`,
`MANIFEST.in`, `pyproject.toml`, `lib.rs`, ...) have a single designated owner per work package.

## 3. Findings: Rust <-> Python seam and JSON v2

### 3.1 `Issue.semantic_json` (rust-semantic-v1)
`pyspector._rust_core.Issue` gains `semantic_json: Optional[str]` (getter) and the constructor gains
trailing optional kwargs; existing positional signature is unchanged. It is a JSON object:

```jsonc
{ "v": 1, "kind": "taint|ast|pattern",
  "function": {"name","qualname","class","line","end_line","is_async","decorators":["app.route('/x', methods=['GET'])"],"params":["host"]},
  "source": {"expression","kind":"<SOURCE_KINDS>","name", "line","col","end_line","end_col"},
  "sink":   {"call","arg_index","arg_keyword","arg_expression","receiver":false,
             "line","col","end_line","end_col","arg_line","arg_col","arg_end_line","arg_end_col"},
  "trace":  [{"kind":"<TRACE_KINDS>","file","line","col","function","expression","note"}],
  "flow_shape": "<FLOW_SHAPES>",
  "framework": {"name","evidence",
                "route": {"path","methods":[],"decorator","handler"},
                "auth":  {"required":null,"mechanisms":[],"evidence":[]}},
  "inputs": {"names":[{"name","location"}], "encoding":"<REQUEST_ENCODINGS>"} }
```
Additive keys the Rust core also emits (consumers must ignore unknown keys): `inputs.tainted` (name of the tainted
input), `sink.arg_tainted` (bool), `end_line`/`end_col` on every trace step, and `framework.name` may be `starlette` or
`drf` (the Python side maps aliases to the fastapi/django adapters). For interprocedural flows `framework`/`route`/`inputs`
describe the entry-point handler while `function`/`sink` describe the sink's function. AST/pattern issues also carry
`framework`/`route`/`auth`/`inputs` and, when a call argument carries taint, `source` + `trace`. Every engine-created issue
has a `semantic_json` (minimal payload when the file is unknown to the semantic index).
Paths are as passed to `run_scan` (the Python side normalises to POSIX relative). Rust provides
best-effort *static* structure (same-file decorators/registrations; Django urlconf/DRF routers/aiohttp
route tables when resolvable). Python adapters complete cross-file route resolution. The issue set
(rule_id/file/line) produced by the engine must be **identical** before/after these changes - they
only enrich. AST JSON gains `end_lineno`/`end_col_offset`; bump `ast_cache.CACHE_VERSION`.

### 3.2 Stable `finding_id`
`pys1-` + first 16 hex of sha256 over canonical JSON of
`[rule_id, family, rel_path, enclosing_function_qualname, sink_call, argument_selector,
 source_kind, normalised_source_expression, occurrence_index]` where `occurrence_index` is the index
among findings with identical earlier components in the same function ordered by position. **No line
numbers** (ID survives unrelated edits); whitespace/quote normalisation per `identity.py`; golden
vectors in tests. `fingerprint` stays the legacy sha1.

### 3.3 Report JSON v2 (additive)
`-f json` keeps `{"summary": {"issue_count"}, "issues": [...]}` and every v1 per-issue key. New
per-issue keys (always emitted): `finding_id, fingerprint, family, sink_family, classification,
classification_reason?, verifier?, source, sink, trace, entry, inputs{required[],encoding},
flow_shape`. New top-level keys: `schema_version: 2`, `scanner{name,version}`, `git{revision}?`,
and with `--verify`/`--fix`: `verify{mode,runtime,summary{...}}`. With `--verify`, per finding:
`exploitation` + `poc` (see `VerificationResult.to_report_fields`); with `--fix`, per finding `fix`
(see `FixResult.to_report_fields`) - key names deliberately mirror JSSpector's so Satori's existing
verification/fix plumbing consumes them. `exploitation.outcome=="verified"` requires complete proof
(schema `if/then` + `proof_errors()`). Old consumers (e.g. Satori's `parsers/pyspector.py`: reads
`issues[*].rule_id,file_path,line_number,description,code,severity,cwe,remediation` after the first
`{`) must keep working byte-for-byte on the v1 subset.

## 4. Rule catalog and classification
`rules/rule-catalog.toml` has one `[[entry]]` per rule id **and** per taint-sink `vulnerability_id`
across `built-in-rules.toml` and `built-in-rules-ai.toml`: `id, family, sink_family,
classification (causal|static-only|unsupported-framework), verifier, reason`. `static-only` entries
carry a documented reason (embedded secrets, weak crypto, dependency advisories, config smells,
DoS/validation sinks with no security-relevant observable effect...). A unit test enforces **every
rule/sink is classified** and every `causal` entry names an existing family verifier or has an
explicit documented exclusion. Finding-level classification = catalog classification, downgraded to
`static-only` when the source is not request-driven (CLI/env/file), and to
`unsupported-framework` when the detected framework has no adapter.

## 5. Runtime verification

### 5.1 Engine flow (`verify/engine.py`)
`VerificationEngine(project_root, options, recipes=None, events=None).verify(descriptors) ->
Dict[finding_id, VerificationResult]`: classify -> choose adapter (`adapters.detect`) -> static
`discover()` -> `resolve_route()` -> family verifier `build_plan()` (native strategies, reordered/
parameterised by exploit-recipe operators within a bounded attempt budget; native order is always the
fallback) -> sandbox prepare/start (once per app, shared by findings) -> execute plans -> collect probe
observations + oracle state -> `evaluate()` -> assemble result -> enforce `proof_errors()`.
Timing/attribution for every phase and recipe goes to `EventLog`. `engine.replay(project_root, plan)`
re-runs a stored plan on another tree (used by the fix proof).

### 5.2 Adapters (`FrameworkAdapter`)
`detect(root) -> Detection|None` (deps + imports, static), `discover(root, detection) -> AppModel`
(entrypoint, routes with params/body schema/auth, health check, databases, project-native launch config:
Procfile, Dockerfile CMD, gunicorn/uvicorn config, `manage.py`, `FLASK_APP`, compose, Makefile; Python
version from `.python-version`/`runtime.txt`/pyproject; requirement files), `resolve_route(app,
descriptor)`, `build_request(app, route, descriptor, value, variant)` (places the tainted value, fills
required siblings, picks encoding). Frameworks: **flask**, **fastapi** (incl. Starlette), **django**
(incl. DRF), **aiohttp**. Databases other than sqlite -> `inconclusive: needs-external-database`.

### 5.3 Sandbox
`Sandbox.prepare/start/stop`, `RunningApp.request(RequestSpec) -> HttpResult`, `.logs()`,
`.probe_events()`, `.read_canary()`. **LocalSandbox**: venv/processes on loopback, guarded by the
disposable check. **DockerSandbox**: copy of the project (no `.git`, no `.env*`, secrets scrubbed,
symlinks contained), image build with network (deps only) cached by content hash `pyspector-verify:<hash>`;
runtime containers: `--read-only` rootfs + tmpfs, `--cap-drop ALL`, `--security-opt no-new-privileges`,
`--pids-limit`, `--memory`, `--cpus`, non-root user, no `-v` of host paths except the read-only project
copy, no Docker socket, env scrubbed, `--network` = per-run `--internal` network
`pyspector-net-<run>` shared with an *oracle* container (HTTP callbacks, canary store, probe-event
sink) and the *driver*: requests reach the app via `docker exec <oracle> python -m
pyspector.verify.oracle.client` (the host never talks to the app directly). All resources are named
`pyspector-*` with a run id and removed in `finally` (plus a janitor for stale `pyspector-*` older than N
hours).

### 5.4 Instrumentation and sink binding
`instrument/callsite.py` rewrites **only the planned call expression** in the sandbox copy
(LibCST) so the call goes through `__pyspector_probe__.wrap(sink_id, file, line, call, arg_selector)(func)(...)`:
records the dangerous argument's digest and whether it carries this run's canary, then delegates
(evaluation order preserved; sync and awaitable results; methods, builtins, C functions). Independently
`_probe_runtime.py` (loaded via `sitecustomize` on `PYTHONPATH`) installs `sys.addaudithook`
corroboration (`os.system`, `subprocess.Popen`, `open`, `socket.connect`, `exec`/`compile`, `import`,
`os.symlink/mkdir/remove`, ...) tagged with the caller frame. Events go to a JSONL file / the oracle
sink. `matched_planned_sink` = file (+line span) + call agree with `SinkTarget`.

### 5.5 Oracle families (all request-driven causal families; safe, deterministic, fresh canaries)

| family | effect observed (oracle kind) | negative control |
|---|---|---|
| command-injection | harmless marker file/echo only reachable via injection (canary-file) | benign value, no marker |
| code-injection | evaluated arithmetic with fresh operands / canary file | literal data |
| ssti | `{{a*b}}` product appears (response-contains) | literal braces unchanged |
| deserialization | payload's `__reduce__`/loader constructor hits oracle or writes canary | benign object |
| dynamic-import | attacker-chosen module imported; module writes canary on import | allowed module |
| sql-injection / orm-injection | boolean/union differential + statement text carries payload at sink (sql-differential) | benign literal |
| path-traversal / file-operation / symlink / cookie-file | read/write/delete/link of sandbox canary outside root | in-root path |
| ssrf | oracle listener receives request with run token (http-callback) | allowed host/none |
| open-redirect | `Location` points at oracle host, not followed (redirect-location) | relative path |
| xss (reflected/stored) | script executes in isolated browser (browser-xss; Playwright, optional; absent browser => `inconclusive`) | escaped/benign string |
| log-injection | forged record in captured log stream (log-stream) | no CR/LF |
| dynamic-attribute / unsafe-format | attacker-chosen attribute read/written, or format string reads probe attr (attribute-probe/response-contains) | allowed attr/plain text |
| plaintext-password | stored credential equals plaintext canary (stored-value) | hashed store |

Other causal rules are added only if a security-relevant observable effect can be demonstrated;
static-only rules (embedded secrets, dependency advisories, weak crypto...) never claim runtime proof.

## 6. Deterministic fixing

### 6.1 Engine
`fix/registry.py` is an allowlist of compiled `FixOperator`s (`id, families, param_schema, match(),
apply(), preconditions, postconditions`), built on LibCST (format-preserving) using the finding's
spans. Recipe data may choose an operator id and typed parameters validated against `param_schema` -
nothing else. `engine.propose_fix(project, descriptor, verification, recipes)` selects (recipe first,
then native) -> `FixProposal(diff, files, operator, params)` or `no-safe-fix`.

### 6.2 Operator families (initial)
shell-free argument execution (`os.system`/`subprocess(shell=True)` -> list argv, `shlex.split` of the
constant skeleton, fixed binary); fixed templates with explicit context (`render_template_string(x)` ->
constant template + context); safe parsing / strict type rejection instead of `eval` (`ast.literal_eval`
/ `int()`/`float()`); parameterised SQL + ORM field allowlists; canonical filesystem-root confinement
(`realpath` + commonpath, reject); SSRF and redirect destination policies (scheme/host allowlist,
resolved-IP checks, same-origin redirects); context-aware escaping / autoescape enforcement; structured
logging with CR/LF normalisation; dynamic attribute allowlists; framework-native password hashing
(`werkzeug.security` / `django.contrib.auth.hashers` / hashlib scrypt fallback); safe serialisation (json
/ `yaml.safe_load` / restricted unpickler) and import allowlists.

### 6.3 Proof sandwich (`fix/proof.py`)
1 reproduce exploit on the original tree -> 2 apply codemod to a copy -> 3 build + run the project's
existing tests (`tests_runner`: pytest/unittest/`manage.py test`/compileall; recorded, never blocks if no
tests exist but records `no-tests`) -> 4 original exploit no longer works -> 5 negative + legitimate
controls still behave (`benign_status`) -> 6 restore vulnerable tree, reproduce exploit again.
`FixResult.proof_errors()` enforces completeness and order. Failure -> `unproven`/`regressed`.

## 7. Recipe evolution (`evolve/`)
Three separate schema-v2 corpora (`src/pyspector/corpus/{detection,exploit,fix}-recipes/recipes/...`),
`schema_version: 2`, `kind`, **canonical content-derived id** (`sha256(canonical json w/o id,
maturity, gates, stats, evidence)[:16]`), `applicability` (class, sink_family, source_kind, entry_shape,
flow_shape, framework), `operators`/`operator`, `preconditions`/negative constraints, `proof` gates,
`maturity`, `gates`, aggregate `stats`. Lifecycle `guidance -> candidate -> stable -> quarantined`;
**maturity is computed by the engine from evidence, never trusted from the JSON**. Runtime use:
guidance inert; candidate only in trusted evolution/experiment runs; **stable** everywhere;
quarantined disabled. Detection recipes compile to extra taint source/sink/sanitizer ruleset fragments
(structural predicates required; never an API-name match alone). Promotion gates: schema + privacy
validation; positive + negative fixtures; peer-review attestation bound to the staged artifact SHA;
success on >=2 independent repository shapes; repository-level holdout pass; no regression of existing
stable recipes (upstream suite + corpus regression). Privacy lint rejects repo names, paths, routes,
concrete payloads, credentials, responses, canaries, literals. Recipe-only promotions may commit and push
to `satori-online` as `satoridev01` (checks: branch == satori-online, diff touches only
`src/pyspector/corpus/**`, attestation present, `--force-with-lease` branch lease) - disabled by
`--local-only`/`--no-evolve`; tests use a local bare remote only. Scheduling: expected utility =
smoothed success rate x applicability confidence / expected cost, deterministic, family-diverse, native
plan always the fallback. Experiment protocol: configs A none, B exploit-only, C fix-only, D
exploit+fix, E all; split train/holdout **by repository**; metrics: verified findings/hour, proven
fixes/hour, time-to-proof, time-to-fix, Docker-minutes, startup failures, p50/p95, false verification,
fix regressions, recipe contribution.

## 8. CLI and online controller
`pyspector scan PATH -f json --verify strict --fix` (options also: `--local`, `--verify-timeout`,
`--verify-concurrency`, `--recipes/--no-recipes`, `--corpus DIR`, `--max-attempts N`, `--allow-incomplete`).
`pyspector online` (registered from `pyspector.online.cli`): repository/time filters (`--since 24h`,
`--language Python`, `--min-stars`, `--limit`, `--repos FILE`, size cap), `--concurrency`, Docker limits
(`--docker-cpus`, `--docker-memory`, `--pids-limit`), budgets (`--run-minutes`, per-phase timeouts),
`--preflight`, `--estimate`, resume (durable SQLite queue with leases; completed repos skipped),
`--local-only`, `--no-evolve`, `--state-dir`. State dir: `online.lock`, `state.json`, `queue.sqlite`,
`events.jsonl`, `runs/<owner>__<repo>/`. Per-repo pipeline: clone (shallow, pinned commit) -> scan ->
classify -> verify -> fix -> record outcome events -> (unless `--no-evolve`) anonymise -> stage ->
review -> promote.

## 9. Release and Satori
`.github/workflows/satori-online-release.yml`: runs only from `satori-online`; gates = unit +
integration + corpus regression + holdout + end-to-end; builds the Linux x86-64 standalone binary
(PyInstaller; CLI + Rust core + stable corpus + schemas), versioned asset
`pyspector-<version>-x86_64-unknown-linux-gnu.tar.gz`, `.sha256`, CycloneDX SBOM, build-provenance
attestation, GitHub Release. `satori/playbooks/code/python/pyspector_v3.yml` (mirror of the Satori
playbooks path `code/python/pyspector_v3.yml`; modelled on `jsspector.yml`): resolves
`releases/latest` dynamically, downloads the Linux binary, verifies the SHA-256, runs `pyspector scan .
-f json --verify strict --fix` (Docker when available, else disposable local mode), never mutates the
corpus. Evolution runs from a trusted checkout (e.g. PGX).

## 10. Testing, fixtures, conventions
- Run tests: `/private/tmp/claude-501/s/053768004122/scratchpad/venv/bin/python -m pytest <paths> -q -p no:cacheprovider`
  (venv has the editable install, Rust ext, flask/fastapi/starlette/uvicorn/django/DRF/aiohttp/httpx/
  libcst/jsonschema/pytest/bs4). Rebuild Rust: `pip install -e . --no-build-isolation -q` (~30 s) - Rust
  owner only. Baseline: 339 unit tests pass.
- New tests are flat: `tests/unit/test_<area>_<topic>.py`; integration in `tests/integration/`
  (`pytest.mark.skipif` when Docker/browser unavailable).
- **Fixture apps** live in `tests/fixtures/apps/<framework>/<name>/`. The scanner's default exclusions
  skip `*/tests/fixtures/*`, `*_test.py`, `*/test_*.py`: tests that *scan* a fixture must first copy it
  to a temp dir (not under `tests/fixtures`) and fixture files must not start with `test_`.
- Every module: type hints, docstring stating purpose + invariants, no TODO stubs, real behaviour, tests
  that run offline. Public functions raise typed errors, never `assert` for input validation.
- `.gitignore` ignores `*.spec`, `*.so`, `build/`, `dist/`: release files need explicit negations.

## 11. Acceptance matrix (PLAN.txt -> automated check)
| criterion | check |
|---|---|
| every causal rule maps to a verifier or documented exclusion | `test_findings_catalog_*` (all rules + sinks) |
| four adapters pass positive + negative fixtures | `test_verify_adapter_*`, `test_verify_e2e_*` per framework |
| verified findings always include causal proof + controls | `proof_errors()` + report schema `if/then` + engine tests |
| published fixes pass the proof sandwich and repo tests | `test_fix_proof_*`, e2e fix tests |
| no private run data in the public corpus | `test_evolve_privacy_*` over the packaged corpus |
| stable recipes do not regress the upstream suite | full `tests/unit` with corpus loaded + corpus regression |
| independent holdout improves over baseline | `evolve.experiment` on the bundled repo-level holdout set |
| latest release installs/runs through `pyspector_v3.yml` | playbook lint + simulated release server test |
| existing JSON consumers unchanged | `test_report_v1_compat_*` (golden v1 subset + Satori parser logic) |
| `main` untouched; custom code + promotions only on `satori-online` | push guard tests (branch/path checks) |

## 12. Rules of engagement for contributors
Edit only the files you own; report needed changes elsewhere. No `git add/commit/checkout/stash/reset`
(the orchestrator commits). Read JSSpector/satori freely, modify neither. Do not read or print
secrets/tokens; never use real credentials. Keep tests deterministic and fast; ephemeral ports; clean up
processes/containers/temp dirs in `finally`. Document deviations from this contract in your report.
