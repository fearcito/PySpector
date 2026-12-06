# Rule classification

Every rule id and every taint-sink `vulnerability_id` of `src/pyspector/rules/built-in-rules.toml` and
`built-in-rules-ai.toml` has exactly one entry in `src/pyspector/rules/rule-catalog.toml`. The table at the
end of this file is generated from that catalog by
`pyspector.findings.catalog.render_rule_classification_markdown()`; a unit test
(`tests/unit/test_findings_catalog.py`) fails when the table drifts from the catalog, when a rule or sink is
missing, when a `causal` entry names a verifier outside the allowed list, or when a `static-only` entry has no
reason. To change a classification edit `rule-catalog.toml`, then regenerate the table:

```
python - <<'PYEOF'
import re, pathlib
from pyspector.findings.catalog import render_rule_classification_markdown as render
p = pathlib.Path("docs/online/rule-classification.md")
text = p.read_text()
marker = "<!-- BEGIN GENERATED TABLE -->"
p.write_text(text[: text.index(marker) + len(marker)] + "\n\n" + render())
PYEOF
```

## Classifications

| classification | meaning |
|---|---|
| `causal` | A request-driven HTTP flow can produce an observable security effect, and a family verifier (a module under `pyspector.verify.families`) can prove it with a harmless canary oracle plus a negative control. |
| `static-only` | The rule never claims runtime proof. The `reason` states why (embedded secrets, weak crypto, insecure TLS configuration, configuration smells, LLM prompt handling with no HTTP-observable effect, DoS/validation sinks, weaknesses without a deterministic oracle, ...). |
| `unsupported-framework` | Causal, but the whole premise is a framework with no adapter (adapters: Flask, FastAPI/Starlette, Django/DRF, aiohttp). No built-in rule is catalogued this way today because every framework-specific rule targets one of the four; the value is produced at finding level (below). |

### Finding-level classification

The catalog value is the ceiling. `finding_classification(entry, source_kind, framework)` only ever moves a
finding down:

* catalog `static-only` stays `static-only`;
* a missing source, or a source that is not request-driven (`cli`, `env`, `file`, `network`, `unknown`),
  downgrades to `static-only` (there is no HTTP flow to exploit);
* a detected framework outside Flask/FastAPI/Django/aiohttp (aliases: `starlette` -> `fastapi`,
  `drf` -> `django`) downgrades a `causal` finding to `unsupported-framework`; an undetected framework is
  left to the adapter detection, which inspects dependencies and imports;
* nothing is ever upgraded.

Rules that detect a risky call structurally (for example `PY107`, `yaml.load`) are `causal` in the catalog
but a finding only stays causal when the Rust core attributes it to an HTTP source.

## Causal families and verifiers

| family | verifier | observable effect |
|---|---|---|
| command-injection | command | request data reaching a shell/process call is observable through a harmless canary-file oracle |
| code-injection | code | request data evaluated as code is observable through fresh-operand arithmetic or a canary file |
| ssti | ssti | request data used as a template string is observable through evaluated arithmetic in the response |
| deserialization | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| dynamic-import | dynamic_import | request data selecting an imported module is observable through a module that writes a canary on import |
| sql-injection | sql | request data in a SQL string is observable through a boolean/union differential with a benign control |
| orm-injection | orm | request data in raw ORM fragments is observable through a differential with a benign control |
| path-traversal | path | request data used as a path is observable through reading a sandbox canary outside the root |
| file-operation | fileops | request data used as a path in read/write/delete is observable through a sandbox canary outside the root |
| symlink | fileops | request data used as a link source/target is observable through a sandbox canary outside the root |
| cookie-file | fileops | request data used as a cookie-jar path is observable through a sandbox canary file |
| ssrf | ssrf | request data used as an outbound URL is observable through a callback to the oracle listener |
| open-redirect | redirect | request data used as a redirect target is observable in the Location header |
| xss | xss | request data marked safe for HTML is observable through script execution in an isolated browser |
| log-injection | log | request data in a log record is observable as a forged record in the captured log stream |
| dynamic-attribute | attribute | request data selecting an attribute is observable through a probe object read/write/enumeration |
| unsafe-format | fmt | request data used as a format/replace template is observable through a probe attribute or response content |
| plaintext-password | password | request password stored unhashed is observable as the plaintext canary in the stored value |

Notes on specific decisions:

* `PY102`/`PY103`/`PY106`/`PROC819`/`SHELL602`/`SHELL689`/`SHELL_BYPASS001` are command injection;
  `PY001`/`PY305`/`PY500`/`GLOBALS843` are code injection. `SEC501` (a regex over the text `exec(`) and
  `PY507` (a generic `.exec()` method on an unknown receiver) are static-only because the dangerous semantics
  cannot be established; the AST-precise rules carry the causal claim.
* `PATH813` (mkdir/makedirs/read/write/unlink/`render` path sinks) is `file-operation` -> `fileops`;
  `OPEN1149` and `AI502` (`open()`) are `path-traversal` -> `path`; `SYMLINK816` and `COOKIE_FILE001` also use
  `fileops`.
* `PY101`, `SQL586`, `SHELL631`, `PERM650`, `SHELL675`, `SQL693` are SQL injection. Several of these ids have
  no detector today (declarative only) and are catalogued by their description and CWE.
* Loaders of model/array files from a path (`joblib.load`, `numpy.load`, `torch.load`, Keras) are static-only:
  exploitation needs an attacker-written artefact already on disk, so a single request cannot prove it.
  Loaders of request-supplied bytes/streams (`pickle`, `yaml.load`, `jsonpickle`, `dill`) are causal;
  `marshal.loads` is static-only because it cannot execute code by itself.
* The AI/LLM prompt-handling rules (`AI101`-`AI106`, `AI903`, `AI904`) and agent-tool rules (`AI108`, `AI503`,
  `AI504`, `AI602`) are static-only: their effects are model-mediated. `AI201`, `AI501`, `AI502`, `AI901`
  keep the sink semantics of an ordinary dangerous sink (pickle/requests/open/yaml) and are causal when the
  source is an HTTP request.
* Sink-only ids (`HASATTR837`, `VARS840`, `DIR849`, `REPLACE879`, `TRANSLATE912`, `BYTEARRAY1008`,
  `ORD1014`, `CHR1017`, `CENTER927`, `LJUST930`, `RJUST933`) have taint sinks but no `[[rule]]`, so the Rust
  core currently reports nothing for them; they are catalogued so adding the rule later needs no catalog
  change.
* Secrets, weak crypto/hash, insecure TLS, CSP/CORS/cookie/debug configuration, container and infrastructure
  configuration, DoS/validation sinks (`random.seed`, `ord`, `chr`, `center`, `ljust`, `rjust`, `bytearray`),
  ReDoS, XXE, LDAP/XPath injection and authentication-weakness heuristics are static-only.

## Catalog

<!-- BEGIN GENERATED TABLE -->

206 entries: 50 causal, 156 static-only.

| id | family | sink family | classification | verifier | reason |
|---|---|---|---|---|---|
| PY102 | command-injection | subprocess | causal | command | request data reaching a shell/process call is observable through a harmless canary-file oracle |
| PY001 | code-injection | eval | causal | code | request data evaluated as code is observable through fresh-operand arithmetic or a canary file |
| PY103 | command-injection | os-system | causal | command | request data reaching a shell/process call is observable through a harmless canary-file oracle |
| PY101 | sql-injection | db-execute | causal | sql | request data in a SQL string is observable through a boolean/union differential with a benign control |
| PY104 | ldap-injection | ldap-search | static-only | - | LDAP injection needs a directory service; the sandbox has none and no LDAP oracle family exists |
| PY105 | xss | markup | causal | xss | request data marked safe for HTML is observable through script execution in an isolated browser |
| PY106 | command-injection | subprocess-shell | causal | command | request data reaching a shell/process call is observable through a harmless canary-file oracle |
| PY107 | deserialization | yaml-load | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| PY201 | weak-crypto | hashlib-md5 | static-only | - | weak cryptographic primitive choice; whether it is exploitable depends on data and usage that no HTTP-observable oracle can establish |
| PY202 | weak-crypto | hashlib-sha1 | static-only | - | weak cryptographic primitive choice; whether it is exploitable depends on data and usage that no HTTP-observable oracle can establish |
| PY203 | insecure-tls | ssl-protocol | static-only | - | insecure TLS/SSH verification configuration; exploiting it needs a network man-in-the-middle, not a request to the application |
| PY204 | weak-crypto | crypto-library | static-only | - | use of an unmaintained crypto library (dependency hygiene); no request-driven runtime effect |
| PY205 | weak-crypto | crypto-library | static-only | - | weak cryptographic primitive choice; whether it is exploitable depends on data and usage that no HTTP-observable oracle can establish |
| PY002 | deserialization | pickle-loads | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| PY301 | deserialization | pickle-load | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| PY302 | deserialization | yaml-load | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| PY303 | xxe | xml-parser | static-only | - | XML bomb / entity expansion is a resource-exhaustion weakness; the effect is denial of service, not a causal security proof |
| PY304 | insecure-temp-file | tempfile-mktemp | static-only | - | local-only or race-condition weakness (temp files, permissions, privileges) that is not reachable through an HTTP request |
| PY305 | code-injection | exec | causal | code | request data evaluated as code is observable through fresh-operand arithmetic or a canary file |
| SANDBOX307 | sandbox-escape | dunder-introspection | static-only | - | object-graph traversal gadget that only matters after code execution is already possible; indicator, not an independent flaw |
| SANDBOX308 | sandbox-escape | dunder-introspection | static-only | - | object-graph traversal gadget that only matters after code execution is already possible; indicator, not an independent flaw |
| G401 | config-smell | flask-run | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| G403 | config-smell | flask-debug | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| G404 | config-smell | django-csrf | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| G405 | insecure-tls | requests-verify | static-only | - | insecure TLS/SSH verification configuration; exploiting it needs a network man-in-the-middle, not a request to the application |
| G101 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G101B | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G102 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G103 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G104 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| YAML001 | deserialization | yaml-load | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| FLASK_DEBUG001 | config-smell | flask-debug | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| G110 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G111 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G112 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G113 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G114 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G115 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G116 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G117 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G118 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G119 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G120 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G121 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G121L | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G122 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G123 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G124 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G125 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G126 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G127 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G128 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G129 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G130 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G131 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G132 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| G133 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| DKR001 | hardcoded-secret | dockerfile | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| DKR002 | container-config | dockerfile | static-only | - | infrastructure/container configuration smell outside the application request path; cannot be exercised through the HTTP app |
| DKR003 | container-config | dockerfile | static-only | - | infrastructure/container configuration smell outside the application request path; cannot be exercised through the HTTP app |
| K8S001 | container-config | kubernetes-manifest | static-only | - | infrastructure/container configuration smell outside the application request path; cannot be exercised through the HTTP app |
| K8S002 | container-config | kubernetes-manifest | static-only | - | infrastructure/container configuration smell outside the application request path; cannot be exercised through the HTTP app |
| TF001 | container-config | terraform | static-only | - | infrastructure/container configuration smell outside the application request path; cannot be exercised through the HTTP app |
| CFG001 | hardcoded-secret | config-file | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| PY500 | code-injection | exec | causal | code | request data evaluated as code is observable through fresh-operand arithmetic or a canary file |
| SEC501 | code-injection | exec | static-only | - | regex heuristic on the text 'exec(' without call/argument structure; the AST-precise rules PY305/PY500 carry the causal claim |
| PY507 | code-injection | exec-method | static-only | - | generic '.exec()' method on an unknown receiver (Qt, SQLAlchemy and others); the dangerous semantics cannot be established statically, so no oracle can be chosen |
| WEB508 | config-smell | csp-header | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| CFG510 | hardcoded-secret | config-file | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| WEB512 | hardcoded-secret | http-header | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| WEB514 | config-smell | x-frame-options | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| SER522 | serialization | serializer | static-only | - | serialising (output direction) tainted data has no security-relevant observable effect; this is an informational detector |
| FILE526 | path-traversal | open-read | static-only | - | matches the attribute 'open.read' without an argument flow; the taint rule OPEN1149 carries the causal path-traversal claim |
| PERM527 | config-smell | file-permissions | static-only | - | local-only or race-condition weakness (temp files, permissions, privileges) that is not reachable through an HTTP request |
| FILE528 | sensitive-file-access | open | static-only | - | opens a constant well-known path; there is no attacker-controlled input to drive |
| TEMP529 | insecure-temp-file | shell-mktemp | static-only | - | local-only or race-condition weakness (temp files, permissions, privileges) that is not reachable through an HTTP request |
| SSL531 | insecure-tls | verify-flag | static-only | - | insecure TLS/SSH verification configuration; exploiting it needs a network man-in-the-middle, not a request to the application |
| WEB575 | config-smell | csp-header | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| SQL586 | sql-injection | db-execute | causal | sql | request data in a SQL string is observable through a boolean/union differential with a benign control |
| SHELL602 | command-injection | subprocess-shell | causal | command | request data reaching a shell/process call is observable through a harmless canary-file oracle |
| CODE607 | config-smell | csp-header | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| SHELL631 | sql-injection | db-execute | causal | sql | request data in a SQL string is observable through a boolean/union differential with a benign control |
| CSP640 | config-smell | csp-header | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| PERM650 | sql-injection | db-execute | causal | sql | request data in a SQL string is observable through a boolean/union differential with a benign control |
| CSP665 | config-smell | csp-header | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| SHELL675 | sql-injection | db-execute | causal | sql | request data in a SQL string is observable through a boolean/union differential with a benign control |
| SHELL689 | command-injection | subprocess-shell | causal | command | request data reaching a shell/process call is observable through a harmless canary-file oracle |
| SQL693 | sql-injection | db-execute | causal | sql | request data in a SQL string is observable through a boolean/union differential with a benign control |
| NET705 | insecure-tls | requests-verify | static-only | - | insecure TLS/SSH verification configuration; exploiting it needs a network man-in-the-middle, not a request to the application |
| CRYPTO708 | weak-random | random-module | static-only | - | non-CSPRNG used for secrets; predictability needs statistical analysis of outputs and has no deterministic HTTP-observable effect |
| AUTH711 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| LDAP717 | ldap-injection | ldap-search | static-only | - | LDAP injection needs a directory service; the sandbox has none and no LDAP oracle family exists |
| XPATH720 | xpath-injection | xpath | static-only | - | XPath injection has no oracle family among the verified families |
| DESER723 | deserialization | marshal-loads | static-only | - | marshal.loads cannot execute code by itself (it only builds code objects); no deterministic harmless effect exists to observe |
| DESER724 | deserialization | function-type | static-only | - | needs an attacker-supplied marshalled code object produced by a separate step; no single-request deterministic oracle |
| PRIV726 | privilege-escalation | os-setuid | static-only | - | local-only or race-condition weakness (temp files, permissions, privileges) that is not reachable through an HTTP request |
| RACE729 | race-condition | os-path-exists | static-only | - | local-only or race-condition weakness (temp files, permissions, privileges) that is not reachable through an HTTP request |
| INFO738 | info-disclosure | traceback | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| LOG741 | log-injection | logging | causal | log | request data in a log record is observable as a forged record in the captured log stream |
| SESS744 | auth-weakness | session-key | static-only | - | authentication/session weakness (timing, enumeration, token lifetime, fixation) that needs multi-step or statistical probing; no deterministic oracle |
| CSRF747 | config-smell | csrf-exempt | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| HTTP750 | header-injection | http-response | static-only | - | modern frameworks reject CR/LF in response headers; the pattern is a regex on a string literal with no argument flow |
| UPLOAD753 | file-upload | request-files-save | static-only | - | unrestricted upload is a policy flaw (type/extension checks) with no deterministic oracle among the verified families |
| CACHE756 | cache-poisoning | cache-set | static-only | - | cache poisoning needs shared-cache and multi-request state; no deterministic oracle |
| TIMING759 | auth-weakness | string-compare | static-only | - | authentication/session weakness (timing, enumeration, token lifetime, fixation) that needs multi-step or statistical probing; no deterministic oracle |
| ENUM762 | auth-weakness | orm-get | static-only | - | authentication/session weakness (timing, enumeration, token lifetime, fixation) that needs multi-step or statistical probing; no deterministic oracle |
| TOKEN771 | auth-weakness | jwt-encode | static-only | - | authentication/session weakness (timing, enumeration, token lifetime, fixation) that needs multi-step or statistical probing; no deterministic oracle |
| OAUTH774 | auth-weakness | oauth-authorize | static-only | - | authentication/session weakness (timing, enumeration, token lifetime, fixation) that needs multi-step or statistical probing; no deterministic oracle |
| API777 | dos | flask-route | static-only | - | missing rate limiting is a capacity/abuse concern, not a request-driven exploit with an observable security effect |
| CORS780 | config-smell | cors-header | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| HTTPS789 | config-smell | django-settings | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| COOKIE792 | config-smell | set-cookie | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| ADMIN795 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| DEBUG798 | info-disclosure | print | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| BACKUP801 | info-disclosure | filename-literal | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| CONFIG804 | config-smell | django-settings | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| HASH807 | weak-crypto | hashlib-sha256 | static-only | - | weak cryptographic primitive choice; whether it is exploitable depends on data and usage that no HTTP-observable oracle can establish |
| RAND810 | weak-random | random-seed | static-only | - | seeding a PRNG with request data makes output predictable but has no security-relevant observable effect |
| SSRF_001 | ssrf | http-client | causal | ssrf | request data used as an outbound URL is observable through a callback to the oracle listener |
| PATH813 | file-operation | filesystem-path | causal | fileops | request data used as a path in read/write/delete is observable through a sandbox canary outside the root |
| SYMLINK816 | symlink | os-symlink | causal | fileops | request data used as a link source/target is observable through a sandbox canary outside the root |
| PROC819 | command-injection | os-popen | causal | command | request data reaching a shell/process call is observable through a harmless canary-file oracle |
| IMPORT825 | dynamic-import | dynamic-import | causal | dynamic_import | request data selecting an imported module is observable through a module that writes a canary on import |
| GETATTR828 | dynamic-attribute | getattr | causal | attribute | request data selecting an attribute is observable through a probe object read/write/enumeration |
| SETATTR831 | dynamic-attribute | setattr | causal | attribute | request data selecting an attribute is observable through a probe object read/write/enumeration |
| DELATTR834 | dynamic-attribute | delattr | causal | attribute | request data selecting an attribute is observable through a probe object read/write/enumeration |
| GLOBALS843 | code-injection | exec-eval-globals | causal | code | request data evaluated as code is observable through fresh-operand arithmetic or a canary file |
| FORMAT864 | unsafe-format | str-format | causal | fmt | request data used as a format/replace template is observable through a probe attribute or response content |
| REGEX870 | dos | re-compile | static-only | - | ReDoS: the only observable effect is response time, which is a weak oracle and never causal proof |
| OPEN1149 | path-traversal | open | causal | path | request data used as a path is observable through reading a sandbox canary outside the root |
| SSTI001 | ssti | render-template-string | causal | ssti | request data used as a template string is observable through evaluated arithmetic in the response |
| ORM002 | orm-injection | django-queryset | causal | orm | request data in raw ORM fragments is observable through a differential with a benign control |
| DESER725 | deserialization | jsonpickle-decode | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| DESER726 | deserialization | dill-loads | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| TLS001 | insecure-tls | requests-verify | static-only | - | insecure TLS/SSH verification configuration; exploiting it needs a network man-in-the-middle, not a request to the application |
| SSH001 | insecure-tls | paramiko-host-key | static-only | - | insecure TLS/SSH verification configuration; exploiting it needs a network man-in-the-middle, not a request to the application |
| JWT001 | auth-weakness | jwt-decode | static-only | - | authentication/session weakness (timing, enumeration, token lifetime, fixation) that needs multi-step or statistical probing; no deterministic oracle |
| ZIPSLIP001 | archive-extraction | extractall | static-only | - | needs a crafted archive upload and an archive-aware oracle; no deterministic oracle among the verified families |
| XXE001 | xxe | xml-parser | static-only | - | XXE needs attacker XML and an out-of-band/file-read oracle for the XML parser; no XXE oracle family exists |
| ORM001 | orm-injection | sqlalchemy-text | causal | orm | request data in raw ORM fragments is observable through a differential with a benign control |
| FLASK001 | config-smell | flask-debug | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| AI002 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| PY306_CACHE | deserialization | pickle-loads | static-only | - | exploitation requires write access to the cache store, not an HTTP request; no request-driven flow |
| SHELL_BYPASS001 | command-injection | subprocess-shell-interpreter | causal | command | request data reaching a shell/process call is observable through a harmless canary-file oracle |
| OPEN_REDIRECT001 | open-redirect | redirect | causal | redirect | request data used as a redirect target is observable in the Location header |
| PLAIN_PWD001 | plaintext-password | orm-create | causal | password | request password stored unhashed is observable as the plaintext canary in the stored value |
| DJANGO_DEBUG001 | config-smell | django-settings | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| RUAMEL_UNSAFE001 | deserialization | ruamel-yaml | static-only | - | constructor-level configuration smell (typ='unsafe'); the data-carrying load call is a separate flow |
| ENV_URL001 | ssrf | env-url | static-only | - | attacker data originates from the process environment or CI, not from an HTTP request, so it cannot be driven through the application |
| COOKIE_FILE001 | cookie-file | cookie-jar | causal | fileops | request data used as a cookie-jar path is observable through a sandbox canary file |
| ENV_GIT_URL001 | ssrf | env-git-url | static-only | - | attacker data originates from the process environment or CI, not from an HTTP request, so it cannot be driven through the application |
| DESER_JOBLIB001 | deserialization | joblib-load | static-only | - | loads from a file path; exploitation needs an attacker-written model file already on disk, so one request cannot prove it |
| DESER_NUMPY001 | deserialization | numpy-load | static-only | - | loads from a file path; exploitation needs an attacker-written array file already on disk, so one request cannot prove it |
| DESER_TORCH001 | deserialization | torch-load | static-only | - | loads a model file; exploitation needs an attacker-written model artefact already on disk, so one request cannot prove it |
| REPLACE879 | unsafe-format | str-replace | causal | fmt | request data used as a format/replace template is observable through a probe attribute or response content |
| TRANSLATE912 | unsafe-format | str-translate | causal | fmt | request data used as a format/replace template is observable through a probe attribute or response content |
| HASATTR837 | dynamic-attribute | hasattr | causal | attribute | request data selecting an attribute is observable through a probe object read/write/enumeration |
| VARS840 | dynamic-attribute | vars | causal | attribute | request data selecting an attribute is observable through a probe object read/write/enumeration |
| DIR849 | dynamic-attribute | dir | causal | attribute | request data selecting an attribute is observable through a probe object read/write/enumeration |
| BYTEARRAY1008 | dos | bytearray | static-only | - | buffer construction from request data; resource use only, no security-relevant observable effect |
| ORD1014 | dos | ord | static-only | - | code-point extraction from request data; input-validation noise, no security-relevant observable effect |
| CHR1017 | dos | chr | static-only | - | character construction from request data; input-validation noise, no security-relevant observable effect |
| CENTER927 | dos | str-center | static-only | - | width argument can allocate memory; resource use only, no security-relevant observable effect |
| LJUST930 | dos | str-ljust | static-only | - | width argument can allocate memory; resource use only, no security-relevant observable effect |
| RJUST933 | dos | str-rjust | static-only | - | width argument can allocate memory; resource use only, no security-relevant observable effect |
| AI101 | ai-prompt-injection | llm-prompt-template | static-only | - | LLM prompt handling; prompt-injection effects are model-mediated and non-deterministic, so there is no HTTP-observable security effect to prove |
| AI102 | ai-prompt-injection | llm-call | static-only | - | LLM prompt handling; prompt-injection effects are model-mediated and non-deterministic, so there is no HTTP-observable security effect to prove |
| AI103 | ai-prompt-injection | llm-chain | static-only | - | LLM prompt handling; prompt-injection effects are model-mediated and non-deterministic, so there is no HTTP-observable security effect to prove |
| AI104 | ai-prompt-injection | llm-sql-agent | static-only | - | LLM prompt handling; prompt-injection effects are model-mediated and non-deterministic, so there is no HTTP-observable security effect to prove |
| AI105 | ai-prompt-injection | llm-python-repl | static-only | - | LLM prompt handling; prompt-injection effects are model-mediated and non-deterministic, so there is no HTTP-observable security effect to prove |
| AI106 | ai-prompt-injection | llm-math-chain | static-only | - | LLM prompt handling; prompt-injection effects are model-mediated and non-deterministic, so there is no HTTP-observable security effect to prove |
| AI107 | ai-config | gradio-interpret | static-only | - | AI framework configuration or logging smell; no request-driven exploit with an observable effect |
| AI108 | ai-agent-tool | agent-tool | static-only | - | grants an LLM agent a powerful tool; the call is chosen by the model rather than by a request-driven data flow, so no deterministic oracle applies |
| AI201 | deserialization | pickle-load | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| AI202 | deserialization | torch-load | static-only | - | loads a model file; exploitation needs an attacker-written model artefact already on disk, so one request cannot prove it |
| AI203 | deserialization | keras-load-model | static-only | - | loads a model file; exploitation needs an attacker-written model artefact already on disk, so one request cannot prove it |
| AI204 | deserialization | joblib-load | static-only | - | loads a model file; exploitation needs an attacker-written model artefact already on disk, so one request cannot prove it |
| AI206 | ai-supply-chain | hf-from-pretrained | static-only | - | AI/ML supply-chain or data-quality risk (model/data provenance); not exercisable through the HTTP application |
| AI205 | deserialization | keras-load-model | static-only | - | loads a model file; exploitation needs an attacker-written model artefact already on disk, so one request cannot prove it |
| AI301 | ai-supply-chain | read-csv-url | static-only | - | AI/ML supply-chain or data-quality risk (model/data provenance); not exercisable through the HTTP application |
| AI302 | ai-supply-chain | hf-load-dataset | static-only | - | AI/ML supply-chain or data-quality risk (model/data provenance); not exercisable through the HTTP application |
| AI303 | ai-supply-chain | model-fit | static-only | - | AI/ML supply-chain or data-quality risk (model/data provenance); not exercisable through the HTTP application |
| AI401 | ai-config | gradio-launch | static-only | - | AI framework configuration or logging smell; no request-driven exploit with an observable effect |
| AI402 | ai-config | langchain-debug | static-only | - | AI framework configuration or logging smell; no request-driven exploit with an observable effect |
| AI403 | ai-supply-chain | hf-from-pretrained | static-only | - | AI/ML supply-chain or data-quality risk (model/data provenance); not exercisable through the HTTP application |
| AI404 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| AI405 | ai-config | system-prompt | static-only | - | AI framework configuration or logging smell; no request-driven exploit with an observable effect |
| AI501 | ssrf | http-client | causal | ssrf | request data used as an outbound URL is observable through a callback to the oracle listener |
| AI502 | path-traversal | open | causal | path | request data used as a path is observable through reading a sandbox canary outside the root |
| AI503 | ai-agent-tool | agent-shell-tool | static-only | - | grants an LLM agent a powerful tool; the call is chosen by the model rather than by a request-driven data flow, so no deterministic oracle applies |
| AI504 | ai-agent-tool | agent-sql-tool | static-only | - | grants an LLM agent a powerful tool; the call is chosen by the model rather than by a request-driven data flow, so no deterministic oracle applies |
| AI602 | ai-agent-tool | agent-subprocess-tool | static-only | - | grants an LLM agent a powerful tool; the call is chosen by the model rather than by a request-driven data flow, so no deterministic oracle applies |
| AI605 | ai-config | agent-verbose | static-only | - | AI framework configuration or logging smell; no request-driven exploit with an observable effect |
| AI606 | ai-config | agent-error-handling | static-only | - | AI framework configuration or logging smell; no request-driven exploit with an observable effect |
| AI701 | ai-supply-chain | document-loader | static-only | - | AI/ML supply-chain or data-quality risk (model/data provenance); not exercisable through the HTTP application |
| AI702 | ai-supply-chain | vector-search | static-only | - | AI/ML supply-chain or data-quality risk (model/data provenance); not exercisable through the HTTP application |
| AI703 | dos | prompt-context | static-only | - | unbounded retrieved context inflates the prompt; the effect is resource use, not a causal proof |
| AI704 | ai-supply-chain | embedding-model | static-only | - | AI/ML supply-chain or data-quality risk (model/data provenance); not exercisable through the HTTP application |
| AI801 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| AI802 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| AI803 | info-disclosure | source-text | static-only | - | configuration smell (debug flag, header, cookie or middleware setting) without a request-driven exploit with an observable security effect |
| AI804 | hardcoded-secret | source-text | static-only | - | embedded secret or credential found in source text; exposure is a static hygiene issue, there is no request-driven runtime effect to prove |
| AI901 | deserialization | yaml-load | causal | deserialization | request data deserialised by an unsafe loader is observable through a harmless reduce/constructor canary |
| AI902 | dos | json-loads | static-only | - | denial-of-service or input-validation sink; no security-relevant observable effect other than resource use, which is not a causal proof |
| AI903 | ai-prompt-injection | llm-output-exec | static-only | - | LLM prompt handling; prompt-injection effects are model-mediated and non-deterministic, so there is no HTTP-observable security effect to prove |
| AI904 | ai-prompt-injection | llm-output-html | static-only | - | LLM prompt handling; prompt-injection effects are model-mediated and non-deterministic, so there is no HTTP-observable security effect to prove |
