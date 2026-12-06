# PySpector Online - user guide

This guide explains how to read and use what `pyspector scan --verify --fix` and `pyspector online` produce. The short
version is in the README section "PySpector Online (satori-online)"; the contract is
[ARCHITECTURE.md](ARCHITECTURE.md); what is tested, and what is not, is in [ACCEPTANCE.md](ACCEPTANCE.md).

Contents: 1 Quick start - 2 Vocabulary (classifications, outcomes) - 3 JSON v2 reference - 4 Controls and proof -
5 Fixes - 6 Runtimes and environment - 7 Recipes - 8 `pyspector online` - 9 FAQ and troubleshooting.

## 1. Quick start

```bash
# 1. static scan only: exactly the upstream behaviour (v1 JSON keys first, plus additive v2 keys)
pyspector scan ./app -f json

# 2. also try to exploit every causal finding inside a sandbox (Docker by default)
pyspector scan ./app -f json --verify strict -o report.json

# 3. and propose + prove fixes for the verified ones (your files are never edited)
pyspector scan ./app -f json --verify strict --fix -o report.json
python - <<'EOF'
import json
report = json.load(open("report.json"))
for issue in report["issues"]:
    fix = issue.get("fix")
    if fix and fix["outcome"] == "proven":
        open("%s.diff" % issue["finding_id"], "w").write(fix["diff"])
EOF
git apply --check pys1-*.diff && git apply pys1-*.diff        # review the diff first, then apply
```

Exit codes of `scan`: `0` success (findings are not an error), `3` the verification infrastructure failed (Docker
unreachable, `--runtime local` outside a disposable environment, ...; the report is still written and every causal
finding is `inconclusive` with the reason). Verification chatter goes to **stderr**, so stdout stays the report;
`PYSPECTOR_VERIFY_PROGRESS=1` additionally streams structured timing events (JSONL) to stderr and
`--events-file FILE` appends them to a file.

## 2. Vocabulary

### 2.1 Finding classification (`classification`, `classification_reason`)

| value | meaning | sandbox? |
|---|---|---|
| `causal` | a request-driven flow in a supported framework whose effect can be observed; a family verifier exists | yes |
| `static-only` | the rule never claims runtime exploitation (embedded secrets, weak crypto, TLS settings, dependency advisories, configuration smells, DoS/validation sinks, ...) or the source is not request-driven (CLI, environment, file) | never |
| `unsupported-framework` | causal in principle but the detected framework has no adapter (adapters: Flask, FastAPI/Starlette, Django/DRF, aiohttp) | never |

The rule table is [rule-classification.md](rule-classification.md). A finding is only ever *downgraded* from its rule's
classification (non-request source -> `static-only`), never upgraded.

### 2.2 Exploitation outcomes (`exploitation.outcome`)

| outcome | meaning |
|---|---|
| `verified` | **causal proof**: the malicious input produced the expected effect, the negative control did not, and the planned sink was observed at the planned file/line with this run's canary in the dangerous argument |
| `not-reproduced` | the application ran, exploit plans were tried, no causal effect was observed (a likely false positive, or a defence the scanner does not model) |
| `inconclusive` | infrastructure uncertainty (build/start/health-check failure, timeout, Docker unavailable, no browser for XSS, external database needed...). **Never a security result**; `reason` says what to fix |
| `skipped` | not attempted on purpose: no route could be resolved, no safe exploit plan exists for the call shape (e.g. argument injection with no harmless gadget), budget exhausted |
| `static-only` / `unsupported-framework` | copied from the classification; the sandbox was never touched |
| `not-attempted` | `--verify` was not requested |

`verified` is enforced in one place (`VerificationResult.proof_errors()`): if any element of the proof is missing the
report says `inconclusive` instead, and the JSON schema rejects a `verified` object without it.

### 2.3 Fix outcomes (`fix.outcome`)

| outcome | meaning |
|---|---|
| `proven` | the complete six-step proof sandwich passed (section 5) - safe to review and apply |
| `unproven` | a candidate diff exists but a sandwich step failed or is missing |
| `regressed` | the codemod blocked the exploit but broke a legitimate control or **your own tests** (`reason` quotes the test summary); not published as a fix |
| `no-safe-fix` | the behavioural contract could not be inferred safely; the vulnerability is reported, no fix is invented |
| `not-attempted` | `--fix` was not requested or the finding was not verified |

## 3. JSON v2 reference

Everything is additive: `-f json` still starts with `{"summary": {"issue_count": N}, "issues": [...]}` and every v1
per-issue key is first and unchanged; `summary` is never extended. Consumers that read only `issues[*].rule_id,
file_path, line_number, description, code, severity, cwe, remediation` (such as Satori's parser, which looks for the first
`{` after the banner) keep working byte for byte. If the enrichment cannot be built the report degrades to v1 keys.

### 3.1 Top level

| key | meaning |
|---|---|
| `schema_version` | `2` |
| `scanner` | `{name, version}` |
| `git` | `{revision}` when the scanned path is a git work tree |
| `verify` | only with `--verify`: `mode`, `runtime` (`docker`/`local`), `summary` (`total`, `verified`, `outcomes{...}`, and with `--fix` `fixes{...}`, `fixes_proven`), `fix`, `runtimes_used`, `recipes{enabled, errors}`, `timing{descriptors_s, verify_s, fix_s, total_s}` |

### 3.2 Per issue (always present)

| key | meaning |
|---|---|
| `finding_id` | `pys1-` + 16 hex: stable, **line-independent** (rule, family, file, enclosing function, sink call, argument, source kind/expression, occurrence index) |
| `fingerprint` | the legacy sha1 fingerprint (unchanged) |
| `family`, `sink_family` | normalised vulnerability class (`command-injection`, `sql-injection`, `xss`, ...) and sink (`os-system`, `db-execute`, ...) |
| `classification`, `classification_reason` | section 2.1 (`reason` for non-causal) |
| `verifier` | the family verifier that can prove it (`command`, `code`, `ssti`, `deserialization`, `dynamic_import`, `sql`, `orm`, `path`, `fileops`, `ssrf`, `redirect`, `xss`, `log`, `attribute`, `fmt`, `password`) |
| `source` | `{expression, kind, name, location}`; kinds: `http-query/form/json/body/header/cookie/path/file/any`, `cli`, `env`, `file`, `network`, `unknown` |
| `sink` | `{call, location, argument{index, keyword, expression, location, receiver}, function}` |
| `trace` | interprocedural taint trace: steps of kind `source, assign, call-arg, param, return, field, container, sink`, each with location, expression, function, note |
| `entry` | `{framework, route{path, methods, handler, handler_qualname, module, decorators, location}, authentication{required, mechanisms, evidence}}` |
| `inputs` | `{required[{name, location, required, role, default}], encoding}`: the tainted parameter plus sibling inputs the request must carry; encoding is `query/form/json/multipart/path/header/cookie/body` |
| `flow_shape` | `direct, concat, f-string, format-call, ...`: selects exploit and fix operators |

### 3.3 With `--verify`

`exploitation` (always, even for static-only: `{"outcome": "static-only", "tried": 0, "reason": ...}`):

| key | meaning |
|---|---|
| `outcome`, `tried`, `how` (verified) / `reason` (otherwise) | section 2.2; `tried` = exploit plans attempted |
| `verifier`, `framework`, `runtime` | what was used (absent when the sandbox was never touched) |
| `plan` | `{plan_id, method, path, encoding, operators[], oracle}`: the winning (or last) plan; `operators` are the exploit-recipe operators applied |
| `controls[]` | `{name, kind: negative\|legitimate, passed, effect_observed, status, detail}` (section 4) |
| `evidence.sink` | `{sink_id, file, line, call, matched_planned_sink, carries_canary, argument_index, argument_digest}`: the instrumented call that was observed |
| `evidence.oracle` | `{kind, observed, detail, data}`: which causal oracle saw the effect |
| `recipes[]` | attribution of recipes consulted: `{id, kind, maturity, role: accelerated\|enabled\|fallback\|rejected}` |
| `timing` | seconds per phase |

`poc` (verified only): `{command, commands[], evidence, output_safety, environment}`. `commands` are `curl` lines for
the exploit, the negative control and the legitimate request, with this run's harmless canary; the port is the sandbox's
and only meaningful while the sandbox runs (use them as a template against your own staging instance).

### 3.4 With `--fix`

`fix` (verified findings only): `{outcome, reason, strategy, operator, params, recipe, file, files, diff,
benign_status, validation{steps[]}, timing}`.

* `operator`/`strategy`: the allowlisted fix operator (section 5.2); `params`: its typed parameters; `recipe`: set when a
  stable recipe chose the operator or its parameters.
* `diff`: a unified diff (paths relative to the scanned root) that applies with `git apply`.
* `benign_status`: HTTP status of the legitimate request after the fix.
* `validation.steps[]`: `{name, passed, detail, data, duration_s}` for the six sandwich steps in order.

## 4. Controls and proof explained

For each attempt the engine plans three requests (they are the `poc.commands`):

1. **exploit**: the tainted value carries a harmless payload built from a fresh per-run canary (e.g. `; echo <canary> >
   <canary-file>`, a `{{a*b}}` product with fresh operands, a boolean/union SQL differential, a URL pointing at the
   oracle listener, ...). Payloads never touch the network outside the sandbox, never read secrets, never persist.
2. **negative control**: the same slot with a benign value. It must **not** produce the effect (`effect_observed` is
   `false`); if it does, the "effect" is not caused by the payload and nothing is verified.
3. **legitimate control**: normal use of the route (also used after a fix to check that behaviour is preserved).

A finding is `verified` only if all of the following hold (and the report carries each of them):

* an oracle (`evidence.oracle`) observed the effect, and its kind is a causal one (`canary-file`, `http-callback`,
  `response-contains`, `sql-differential`, `redirect-location`, `browser-xss`, `log-stream`, `stored-value`,
  `attribute-probe`, ...). HTTP status codes, error pages and response time are **never** accepted as proof;
* the planned sink was observed (`evidence.sink.matched_planned_sink`): the instrumented call at the planned file and
  line ran, and its dangerous argument carried this run's canary (`carries_canary`). A script that "works" through an
  unrelated code path therefore does not count;
* a negative control exists and passed with no effect; every control passed (in `lenient` mode a failing *legitimate*
  control is recorded but the negative control and the sink binding are never relaxed);
* reproduction evidence exists.

Instrumentation rewrites **only the planned call** in a copy of your project inside the sandbox; the probe is stdlib-only
and corroborated by audit hooks (`os.system`, `subprocess.Popen`, `open`, `socket.connect`, `exec`, `import`, ...).

## 5. Fixes

### 5.1 The proof sandwich

A fix is published (`proven`) only after, in this order:

1. `reproduce-original` - the exploit works on the original tree (and the controls behave);
2. `apply-codemod` - the allowlisted LibCST codemod is applied to a **copy**;
3. `build-and-tests` - the copy compiles and the **project's own tests run** (pytest, unittest or `manage.py test`;
   `data.framework` and `data.summary` record what ran; with no tests the step records `no_tests: true` and a compile
   check, which never blocks, whereas a failing suite blocks and gives `regressed`);
4. `exploit-blocked` - the original exploit no longer produces the effect;
5. `controls-preserved` - the negative and legitimate controls still behave;
6. `restore-and-reproduce` - the vulnerable tree is restored and the exploit reproduces again (so the earlier "blocked"
   was caused by the fix, not by flakiness).

If the behaviour cannot be preserved safely the result is `no-safe-fix` with the vulnerability still reported.

### 5.2 Operators

Operators are compiled, allowlisted LibCST codemods. Recipes may choose an operator and set typed parameters (validated
against the operator's schema) - nothing else.

| operator id | family | parameters |
|---|---|---|
| `shell-free-argument-execution` | command-injection | `reject_leading_dash` |
| `safe-parse-instead-of-eval` | code-injection | `parser` (`auto/literal/int/float/json`), `strict_types` |
| `fixed-template-with-context` | ssti | `escape` |
| `safe-deserialization` | deserialization | `wire_format` (`auto/json`), `allowed_classes` |
| `import-allowlist` | dynamic-import | `allowed`, `mode` (`auto/allowlist/segment`) |
| `parameterized-sql-query` | sql-injection | `paramstyle` (`auto/qmark/format`), `identifier_allowlist` |
| `orm-field-allowlist` | orm-injection | `allowed`, `allow_descending`, `fallback` |
| `canonical-root-confinement` | path-traversal, file-operation, symlink, cookie-file | `contract` (`auto/confine/leaf-only`), `violation` |
| `ssrf-destination-policy` | ssrf | `mode` (`auto/allowlist/public-address`), `allowed_hosts`, `schemes`, `redirects` |
| `redirect-destination-policy` | open-redirect | `allowed_hosts`, `same_origin`, `fallback` |
| `context-aware-escaping` | xss | `mode` (`auto/format/escape`) |
| `normalize-log-crlf` | log-injection | `mode` (`escape/strip/repr`) |
| `dynamic-attribute-allowlist` | dynamic-attribute | `policy` (`auto/allowlist/public-names`), `allowed`, `exclude_sensitive` |
| `safe-format-values` | unsafe-format | `mode` (`auto/escape-braces/simple-fields/safe-substitute`) |
| `framework-password-hashing` | plaintext-password | `scheme` (`auto/werkzeug/django/scrypt`), `include_verifier`, `check_other_modules` |

### 5.3 Applying a fix

```bash
python - > fix.diff <<'EOF'
import json, sys
report = json.load(open("report.json"))
issue = next(i for i in report["issues"] if i["finding_id"] == "pys1-...")
sys.stdout.write(issue["fix"]["diff"])
EOF
git apply --check fix.diff && git apply fix.diff
pytest                                 # your own tests, once more
```

A fix may add a small helper function to the module (for example `_pyspector_safe_redirect`); review it like any other
change. Known limitation: the `ssrf-destination-policy` operator validates the destination before the request is sent,
so a DNS-rebinding window between validation and connection remains (documented in the operator).

## 6. Runtimes and environment

* `--runtime docker`: the application runs in a container with a read-only root (plus tmpfs), all capabilities dropped,
  `no-new-privileges`, pids/memory/CPU limits (`--pids-limit`, `--docker-memory`, `--docker-cpus`), a non-root user, no
  Docker socket, no host mounts except a read-only copy of the project (no `.git`, no `.env*`, secrets scrubbed,
  symlinks contained) and an **internal** per-run network shared with an oracle container; requests are driven through
  that container, never from the host. The image build has network access for dependency installation only.
  All resources are named `pyspector-*` and removed in a `finally` (plus a janitor for stale ones).
* `--runtime local` (or `--local`): host processes on loopback. Refused unless `PYSPECTOR_DISPOSABLE=1` or `/.dockerenv`.
  Use it in CI containers and throw-away VMs only.
* `--runtime auto` (default): Docker when a daemon answers, otherwise a clear refusal explaining the two options.

| variable | meaning |
|---|---|
| `PYSPECTOR_DISPOSABLE=1` | declares the environment disposable (enables the local runtime and host-side project tests) |
| `PYSPECTOR_VERIFY_PROGRESS=1` | stream structured timing events (JSONL) to stderr |
| `PYSPECTOR_VERIFY_MODE`, `_RUNTIME`, `_TIMEOUT`, `_BUILD_TIMEOUT`, `_START_TIMEOUT`, `_REQUEST_TIMEOUT`, `_ORACLE_WAIT`, `_CONCURRENCY`, `_MAX_ATTEMPTS`, `_ALLOW_INCOMPLETE`, `_KEEP_ARTIFACTS`, `_SEED`, `_INSTALL_DEPS` | defaults of the corresponding `--verify` options (explicit option > variable > default); `PYSPECTOR_VERIFY_INSTALL_DEPS=0` uses the interpreter's own packages instead of building a dependency environment (offline use) |
| `PYSPECTOR_CORPUS_DIR` | recipe corpus to use instead of the packaged one (same as `--corpus`) |
| `PYSPECTOR_XSS_BROWSER` | browser selection for the XSS oracle (Playwright is optional) |
| `PYSPECTOR_ATTEST_KEY` / `PYSPECTOR_ATTEST_KEY_FILE` | HMAC key that signs promotion attestations (maintainers; never printed) |
| `PYSPECTOR_BOT_EMAIL` | e-mail of the `satoridev01` identity used for recipe commits |
| `PYSPECTOR_NO_PARALLEL=1` | disable the parallel parser pool (used by the frozen binary) |
| `GITHUB_TOKEN` / `GH_TOKEN` | read-only token for `pyspector online` discovery |

## 7. Recipes lifecycle

`guidance -> candidate -> stable -> quarantined`; the maturity is **calculated** from evidence on load and never taken
from the file.

| maturity | used at runtime | how it is earned |
|---|---|---|
| `guidance` | never (inert) | one observation, or incomplete evidence |
| `candidate` | only in trusted evolution/experiment runs | schema + privacy valid, positive and negative fixtures, bound peer review, observed proof |
| `stable` | by every scan (and bundled into the binary) | candidate + at least two independent repository shapes + a repository-level holdout pass + no regression of existing stable recipes |
| `quarantined` | never | any false match, failed negative, unsafe event, regression or privacy/schema failure; sticky until released by evidence |

An **exploit recipe** reorders or parameterises exploit attempts (operators such as `encode-as-base64`,
`move-entry-to-query`, `select-oracle-family`) within the same attempt budget as the native strategy, which always keeps
a slot. A **fix recipe** names a fix operator and typed parameters. A **detection recipe** compiles to extra
taint source/sink/sanitizer rules (structural predicates only; an API name alone never matches). Recipes contain only
vocabulary tokens: no repository names, paths, routes, payloads, credentials, responses or canaries.

Commands: `pyspector recipes stats|validate|lint|show` (read-only) and `stage|review|promote|publish` (maintainer
workflow; `publish` is a dry run unless asked, and refuses anything but recipe files on `satori-online` with a valid
attestation and branch lease). See [EVOLUTION.md](EVOLUTION.md) for how the shipped corpus was derived and measured.

## 8. `pyspector online`

See [ONLINE.md](ONLINE.md) for every option, the state directory, resume, budgets and the learning pipeline. In short:
`--preflight` and `--estimate` are safe to run anywhere; `--local-only` makes no remote effect at all; `--no-evolve`
consumes recipes but learns nothing; `--publish` is an explicit opt-in that pushes recipe-only changes to `satori-online`
from a trusted checkout. Private evidence stays in `--state-dir`.

## 9. FAQ and troubleshooting

**Every finding is `inconclusive` with `docker-unavailable`.** No Docker daemon answered. Start Docker, or - only in a
disposable environment - use `PYSPECTOR_DISPOSABLE=1 ... --runtime local`. Exit code 3 signals this.

**`not-disposable` / "refuses to run untrusted repository code on the host".** You asked for the local runtime outside a
disposable environment. This is deliberate. Use Docker, or run inside a container/VM and set `PYSPECTOR_DISPOSABLE=1`.

**`build-failed`, `start-failed`, `health-timeout`.** The sandbox could not build or start the application (missing
dependency pins, an entrypoint that needs configuration, a server that never answers its health check). The reason holds
the tail of the output. Provide a `requirements.txt`/`pyproject.toml`, a `Procfile`, `FLASK_APP`, `manage.py` or a
Dockerfile `CMD` the discovery can read; raise `--verify-timeout`, `PYSPECTOR_VERIFY_BUILD_TIMEOUT` or
`PYSPECTOR_VERIFY_START_TIMEOUT` for slow builds.
Imports that the dependency files do not declare are installed automatically when they map to a known
distribution (for example `telegram` -> `python-telegram-bot`, `sqlalchemy` -> `SQLAlchemy`); unknown import names
are never guessed and must be declared.

**`needs-external-database`.** The application needs PostgreSQL/MySQL/... (only SQLite is provided). The finding stays
reported statically; nothing is claimed.

**XSS findings are `inconclusive` (`browser-unavailable`).** XSS is verified by executing the page in an isolated browser
(Playwright, optional). Without one, XSS is never `verified`. Under Docker the browser must reach the sandbox network;
that integration is a documented follow-up, so use the local runtime for XSS today.

**A finding is `not-reproduced` but I think it is real.** Possible causes: authentication the discovery could not mint a
session for, a required sibling input it could not infer, a payload shape outside the allowlisted operators, or a
genuine false positive. `exploitation.plan`, `tried` and `--events-file` show what was attempted. Increase
`--max-attempts`. A not-reproduced result is *absence of proof*, not proof of safety.

**`skipped`: "argument injection: no harmless gadget is known".** The tainted value only reaches an argv element of a
command (`subprocess.run([...])`); there is no harmless way to demonstrate it, so none is attempted.

**A fix is `regressed`.** The codemod removed the vulnerability but your tests (or a legitimate control) fail after it;
the reason quotes the test summary. The fix is not published. Adjust the code by hand using the diff as a guide, or add
a recipe parameter (for example an explicit allowlist) through a recipe.

**A fix is `no-safe-fix`.** The intended behaviour cannot be inferred (for example a redirect built as
`"https://" + host` with no allowlist anywhere). The vulnerability is still verified; decide the policy yourself.

**Does `finding_id` change between runs?** Ids ignore line numbers but include the enclosing function
and sink call; renaming the function or changing the sink call changes the id by design.

**Can I use it without Docker or Rust?** The scanner needs the compiled Rust core (wheel or source build; the release
binary bundles it). Verification needs Docker or a disposable environment; without either, run plain
`pyspector scan` (no `--verify`) and nothing else changes.

**Does it call an LLM or any external service?** No. The only network use is the dependency installation of the sandbox
image build and, for `pyspector online`, GitHub discovery and clone.

**Where do I report a wrong `verified`?** A false verification is the most serious defect class: keep the report
(`--events-file`, the `poc.commands`) and open an issue; the proof contract (`proof_errors()`) is covered by mutation
tests in `tests/acceptance`.
