# Request-source coverage of the Rust core (work package F2b)

`PLAN.txt`: "The first complete version will cover every causal request-driven PySpector rule for Flask,
FastAPI/Starlette, Django/DRF, and aiohttp."  The taint engine only knew a handful of request spellings
(`request.args.get`, `request.GET.get`, `request.POST.get`, `request.form.get`, `request.get`, the subscript
containers `request.GET/POST/FILES/COOKIES/META/headers/args/form/values/json[...]`) and seeded the parameters of
handlers declared with an *attribute-form decorator* (`@app.route`, `@routes.get`, ...).  So `run_scan` reported
nothing for aiohttp handlers registered by call, Starlette endpoints, Django/DRF views mapped by a urlconf,
`@api_view` functions, and every read the rules do not spell (`request.cookies`, `request.match_info`,
`await request.json()`, `request.META.get`, `request.data`, ...).

This document is the contract of the model that closes that gap: what is a source, how handlers are recognised,
how the old issue set is protected, what the review of the additions found, and what is deliberately not covered.
The code is `analysis/sem/requests.rs` (evidence + reads), `analysis/sem/frameworks.rs` (handlers, routes, seeds),
`analysis/taint_analysis.rs` / `provenance.rs` (engine integration), tests `tests/unit/test_rust_sources_*.py`,
fixtures `tests/fixtures/rust_regression/*_sources.py`.

## 1. What changed, in one paragraph

A **request read** is `<request object>.<input attribute>...` where the identifier really is the framework request
object (section 2) and the attribute names client input (section 3).  The engine represents every read of a
function by one synthetic taint-state key, so all existing propagation (assignments, receivers, subscripts, `or`
defaults, f-strings, call arguments, returns, loops, `with`, class attributes, summaries) applies unchanged.
Handler **URL variables** (Django/DRF `pk`, `**kwargs`, FastAPI query/path parameters of `add_api_route` functions,
Flask view arguments of `add_url_rule` functions, ...) of positively identified handlers are seeded as input.  Both
carry a dedicated origin (`TaintOrigin::ReqInput`) that behaves exactly like `HttpRequest` at sinks but lets the
engine tell *what the model adds* from *what the rules already produced* (section 5).  `built-in-rules.toml` is
**not** modified: see section 9.

## 2. Evidence that an identifier is the request object

Never "a variable named `request`".  A name denotes the request object in a function when one of these holds:

| evidence | applies to | notes |
|---|---|---|
| parameter named `request`/`req` of a **handler** | aiohttp handlers (decorator `@routes.*`, `add_get/post/put/delete/patch/head/options/route/view`, `web.get/post/route/view` inside `add_routes([...])`, `resource.add_route`, bound methods `router.add_get(p, self.method)`, sub-applications), Starlette endpoints (`Route`, `Mount(routes=[Route...])`, `add_route`, `HTTPEndpoint` classes), FastAPI functions registered with `add_api_route`, Django function/class views reachable from a urlconf, `@api_view`/`@require_*`/`@action` functions, DRF `APIView`/`ViewSet` methods | handler = `EntryInfo::is_entry`/`strong`/`view_class` of `frameworks::infer_entry` |
| parameter **annotated** with a framework request type (`web.Request`, `starlette.requests.Request`, `fastapi.Request`, `HttpRequest`, DRF `Request`) | any function, also unregistered helpers | the annotation must resolve through the module's *absolute* imports to aiohttp/starlette/fastapi/django/rest_framework/flask; `requests.Request`, `urllib.request.Request`, a relative `from .web_request import Request` do not count |
| `self.request` | methods of class-based views whose bases are Django/DRF generic views or `web.View` | `self.kwargs[...]` / `self.args[...]` are URL arguments there |
| Flask's global `request` / `flask.request` | any function of a module that imports it (`from flask import request [as r]`, `import flask`) | a parameter or a local binding of the same name shadows it |
| local alias | `req = request`, `r = self.request` | up to three alias rounds |

Not evidence: a parameter named `request` of an *unregistered, unannotated* function in aiohttp/Starlette/Flask
code (conservative: such helpers are only covered when they are annotated, see section 8), a dict called `request`,
`self.request` of a class that is not a view, anything in a module that mentions no web framework and is not
registered by another module.  Django is the exception: every top-level function of a module that imports django is
treated as a view (the engine's route inference already does so), because Django views are plain functions.

## 3. What a read is (`INPUT_ATTRS`) and how it is classified

`<request object>.<attr>` is a read when `attr` is one of the following; the semantic source `kind` comes from
`sem/sources.rs::classify`, the `name` is the constant key read (`request.cookies.get("sid")` -> `sid`,
`await request.post()` then `form["cmd"]` -> `cmd`).

| attribute | kind | frameworks |
|---|---|---|
| `args`, `GET`, `query`, `query_params`, `query_string`, `rel_url` (`.query`) | `http-query` | Flask, Django, aiohttp, Starlette, DRF |
| `match_info`, `view_args`, `path_params`, `self.kwargs` | `http-path` | aiohttp, Flask, Starlette, Django CBV |
| `form`, `POST`, `post()` | `http-form` | Flask, Django, aiohttp, Starlette (`await request.form()`) |
| `values` | `http-any` | Flask |
| `files`, `FILES`, `multipart()` | `http-file` | Flask, Django, DRF, aiohttp |
| `json`, `get_json` | `http-json` | Flask, aiohttp/Starlette (`await request.json()`) |
| `data`, `body`, `text()`, `read()`, `content`, `stream`, `get_data`, `raw_post_data` | `http-body` | Flask, Django, DRF (`request.data`), aiohttp, Starlette |
| `headers`, `META`, `environ` | `http-header` | all |
| `cookies`, `COOKIES`, `get_signed_cookie` | `http-cookie` | all |

Deliberately **not** reads: `request.app`, `config_dict`, `method`, `user`, `auth`, `session`, `state`, `scope`,
`client`, `endpoint`, `url_rule`, `resolver_match`, and the URL itself (`path`, `path_info`, `url`, `host`,
`full_path`, `referrer`): the URL is at best partially attacker-chosen and is mostly used for same-origin
redirects and logging (the first review run showed a `HttpResponseRedirect(self.request.path.replace(...))`
finding, which is why they were dropped).

### Rule-owned chains

The established rules keep their behaviour.  A chain the rules already treat as a source - a call whose name
matches a `[[taint_source]]` (`request.args.get(...)`, `request.GET.get(...)`, `request.json.get(...)`,
`request.get_json()`, ...) or a subscript of an `HTTP_CONTAINERS` entry (`request.args[..]`, `request.headers[..]`,
`request.COOKIES[..]`, ...) - is **not** a read of the model, whatever position it appears in.  Consequence: what the
model adds never starts at a rule-defined source.  Chains under `await` are never rule-owned (`x = await
request.json()` is a plain name flow for the rules).

## 4. Handler recognition and route context

`frameworks::infer_entry` (the same inference that fills `semantic_json.framework`) gained `strong`,
`view_class`, `self_request` and `seed_params`:

* **strong** = decorator route, resolved registration, HTTP verb / viewset action of a class-based view, or a
  `@api_view`/`@require_*`/`@action` function.  Seeds and `self.request` need strong evidence.
* **URL variables** (`seed_params`) of a strong handler: Flask - every parameter (Flask passes URL variables
  only); FastAPI/Starlette - every parameter `fastapi_param` classifies (path/query/header/cookie/form/body; `Depends`
  parameters are not input); Django/DRF/aiohttp - the parameters named by the route template (**any** path the view is
  registered under: `Scan.as_view()` registered at `scan/` and `scan/<str:scan_id>/` seeds `scan_id`), `**kwargs` of
  Django/DRF views, and - only when no route template is known - the parameters without a default.  A defaulted
  parameter that the route does not name (`def view(request, template_name="x.html")`) is not input.
* **Inert URL variables are not input.**  A variable whose route constrains it to digits/letters/`_`/`-`
  (Django `<int:..>`/`<uuid:..>`/`<slug:..>`, Flask `<int:..>`/`<float:..>`, regex `(?P<id>\d+)`, `[a-z\-]+`, `[\w-]+`,
  aiohttp `{n:\d+}`, Starlette `{n:int}`) or annotates a FastAPI parameter with a number/date/UUID type cannot carry a
  shell, SQL, path or URL payload (the aiohttp adapter test `test_digits_only_path_parameter_cannot_carry_the_payload`
  says the same from the verification side).  They are not seeded, a `match_info` / `view_args` / `path_params` /
  `self.kwargs` read of such a variable is dropped, and `**kwargs` is not input when every variable of every route is
  inert.  `str` (the default) and `path` are not inert (`path` admits `..` and `/`).
* Route resolution additions: `resource.add_route("GET", handler)` (path from `add_resource`), bound methods
  (`router.add_get("/p", self.handle)` resolves to the unique method of that name in the registering file),
  `app.add_subapp("/p", sub)` for a sub-application held in a variable or built by a factory function of the same
  module (`return api`), `sub.add_routes(routes)` for `RouteTableDef` decorators, aiohttp's two-argument
  `resource.add_route("GET", handler)` is no longer mistaken for Starlette's `add_route(path, endpoint)`, DRF classes
  registered under several paths, `flask.views.View.dispatch_request`.  Cross-file mounts stay
  with the Python adapters (the Rust side resolves what one scan of the module graph proves).

## 5. Discipline: the old issue set is a subset of the new one

Three mechanisms keep the established analysis bit-identical and make every addition attributable:

1. **`ReqInput` origin + additive findings.**  A finding whose sink arguments are tainted *only* by `ReqInput` is
   **additive** (decided exactly: the sink is re-evaluated on the state with every `ReqInput` origin stripped).  An
   additive finding never displaces or merges away a finding the rules produced at the same (file, line, CWE): it
   is resolved against the rule-defined survivors afterwards (the survivor keeps its identity and gains the taint
   payload; `subprocess.run(cmd, shell=True)` stays the AST rule `PY106` instead of being replaced by the taint
   rule `PY102`, which would outrank it by severity).
2. **Layered analysis.**  The established filters decide when a function is (re)analysed from origins the rules
   produce; `ReqInput`-only triggers analyse the function too, but such a function may only contribute `ReqInput`
   information to summaries, call-site taint and class attributes, and in the final pass of a large project
   (> 5000 functions) it only reports additive findings.  Without this, the request model made the engine analyse
   files the established file filter skips and surfaced old-origin flows (`yaml.load`-stored attributes in
   `contrib/sitemaps`) as "additions" - the corpus run caught it, `test_large_project_keeps_the_established_file_filter`
   pins it.
3. **Explainability + precision for additions.**  An additive finding must be explained by a chain that *starts at
   a request-model source* (`Step::weak` roots; chains rooted at rules always win the explanation of a finding both
   explain, so old payloads do not change).  Flows the provenance cannot attribute (taint that travelled through the
   engine's cruder rules, e.g. the result of a sink call) are not reported.  Values wrapped inline in a sanitizer
   or a numeric coercion (`"echo " + shlex.quote(request.query["q"])`, `int(request.cookies.get("n"))`) do not reach
   the sink; `shlex.quote` only counts for shell sinks (`triggers_on`), `html.escape` for XSS, ... exactly like the
   assignment form `q = shlex.quote(x)` the engine already modelled.

## 6. `semantic_json` for the covered handlers

* `source.kind/name/expression` as in section 3; reads under `await` name the awaited call
  (`await request.post()`), reads through a variable name the key read later (`form["cmd"]`, `jar.get("job")`).
* `framework.name` is `aiohttp`, `starlette`, `fastapi`, `flask`, `django` or `drf`; `framework.route` carries
  path/methods/handler of the handler the request came in through (interprocedural flows describe the entry point,
  `function`/`sink` the sink's function).
* `inputs.encoding` follows the kind (`query|form|json|multipart|path|header|cookie|body`), `inputs.tainted` is the
  input name, `inputs.names` lists the reads of the handler body.
* `trace`: `source -> [assign...] -> sink` for a read in the handler, `source -> sink` for an inline read or a seeded
  URL variable, `source -> call-arg -> param -> sink` through a helper.

## 7. Fixtures and tests

Fixtures (data, never imported or scanned in place; scanned through `python_files_data` with relative names):

| file | exercises |
|---|---|
| `aiohttp_sources.py` | every aiohttp read, registration shapes (`add_get/add_post/add_view/add_route`, `resource.add_route`, `web.get/post` in `add_routes`, bound method, sub-application), `web.View`, helper flows, annotated helper, negatives (client session `.json()`, local `request` dict, `request.app[..]`, unregistered handler) |
| `starlette_sources.py` | Starlette `Route`/`Mount`/`add_route`/`HTTPEndpoint`, `query_params/path_params/json()/form()/body()/headers/cookies`, FastAPI `add_api_route`, the existing `.json()` network rule |
| `flask_sources.py` | `values/cookies/headers/files/data/json/view_args/stream`, `flask.request`, alias, inline, `or` default, helper, blueprint, `MethodView`, `add_url_rule`, shadowed proxy |
| `django_sources.py` + `django_sources_urls.py` | `COOKIES/META/headers/FILES/body`, URL variables, `**kwargs`, CBV `self.request` / `self.kwargs`, annotated helper |
| `drf_sources.py` + `drf_sources_urls.py` | `request.data/query_params/FILES`, `APIView` registered twice, `ViewSet` + router + `@action`, `@api_view` |

Every statement the scanner must report carries `# VULN <RULE> <kind>[:<name>]`, every look-alike that must stay
silent `# SAFE <reason>` (non-input attribute, application state, `int()` coercion, assignment and inline
`shlex.quote`, reflection without sink, unregistered/unannotated helper, shadowed or local `request`).  The tests
derive the expected `(rule, line)` set from those markers, so the files can be edited as long as the markers stay on
the dangerous line.  `test_rust_sources_regression.py` pins the superset discipline over the older
`rust_regression` fixtures.

## 8. Known limits (deliberate)

* Helpers that receive the request object through a plain call and are neither registered nor annotated
  (`def helper(request): ...` in aiohttp/Starlette/Flask code) are not modelled; annotate them
  (`request: web.Request`) to be covered.  Django modules are covered as described in section 2.
* Non-verb methods of a registered class-based view (`get_context_data`, `get_object`) are covered
  (`self.request`) but carry no route in `semantic_json` (the route inference labels HTTP verbs only).
* `async for` / `async with` bodies are not unfolded by the CFG builder (existing behaviour): assignments inside
  them do not propagate taint, sinks inside them see the state before the statement.
* Guards (`if host not in ALLOWLIST: raise`), regex-constrained tokens and framework-level validators are not
  modelled (path-insensitive engine); the verifier is what separates those from exploitable flows.
* The request URL (`request.path/url/host`) and `request.user`/`session` are not inputs (section 3).

## 9. Why `built-in-rules.toml` is unchanged

New `[[taint_source]]` entries would be matched by the engine's substring rule
(`call_name.contains(function_call) || function_call.contains(call_name)`): the reverse direction makes
`request.cookies.get` match every call named `cookies.get` or `get`, `request.query_params.get` every
`params.get`, ... i.e. any dict in any module.  The model above is gated by handler evidence instead, which is the
point of the work package ("do not treat non-request `request` variables or library-internal code as sources").
`rules/rule-catalog.toml` and `docs/online/rule-classification.md` are unchanged for the same reason (no rule id was
added).

## 10. Results

All numbers below were produced with the tooling kept next to this work (corpora, baseline and scripts are
local scratch data, not committed); the committed, repeatable parts are the unit tests named in section 7.

### 10.1 Regression: the old issue set is a subset of the new one

76 corpus x ruleset combinations (default / `noexcl` / `ai` rules over PySpector `src`, the JSSpector scripts,
the satori directories, `rr_cases` (the `rust_regression` fixtures), vllm, Django, Flask, FastAPI/Starlette, aiohttp,
DRF, werkzeug, pip, setuptools, ...), each scanned twice per run and compared with the stored pre-change baseline
(K = 4 runs of the engine before the semantic layer, tuples stored as (rule, file, line, severity) with their
min/max multiplicity because the engine is slightly non-deterministic):

* all 76 combinations OK: **0 baseline tuples lost** (a tuple with minimum multiplicity > 0 had to be present in
  both runs of the combination), and **23 combination-level additions that are 8 distinct findings** (7 in
  `rr_cases` x 3 rulesets, 1 in Django x 2 rulesets), listed in 10.2.  The old engine is slightly non-deterministic
  on Django (hash-map order picks between same-named functions; the baseline keeps min/max per tuple): 16 runs of
  the old and 16 of the new engine give tuple unions that differ by exactly the one addition below, in neither
  direction otherwise.
* severity changes: 0.
* the 166 bundled fixture apps (`tests/fixtures/apps/*/*`, vulnerable and safe variants) and 6 further local
  application corpora (OWASP crAPI workshop service, a Django training app, Flask SSTI training apps, unguard
  services, a small private Django app): 0 baseline tuples lost, 0 severity changes.

### 10.2 Additions and their review

Additions = reported `(rule, file, line)` that the baseline does not contain.  Corpus runs: 8 unique additions in
the 76 combinations (7 in `rr_cases`, 1 in Django); bundled fixture apps: 24; local application corpora: 3
(crAPI).  That is **35 additions in total - fewer than the 60 the review asked for - so all of them were
reviewed**.  Every addition's `semantic_json.source` starts at a newly modelled source (read off the request
object, or a URL variable of a resolved handler): checked mechanically over all 35 (kind `http-*`, expression not
one of the rule spellings), and by `test_rust_sources_regression.py` for the pinned fixtures.

Classification: **TP** the flow is real (attacker-controlled input reaches the sink without a neutralising check a
reader can see); **plausible** the flow exists but a guard, validator, constraint or confinement function that the
engine does not model decides exploitability (the verifier settles those); **FP** the reported flow is wrong
(not request-controlled, neutralised by something the engine models or by a constraint the model should know,
or attributed to an unrelated source).

| corpus | additions | TP | plausible | FP |
|---|---|---|---|---|
| `rr_cases` (older `rust_regression` fixtures) | 7 | 7 | 0 | 0 |
| bundled fixture apps | 24 | 21 | 3 | 0 |
| crAPI workshop service | 3 | 2 | 1 | 0 |
| Django (library code) | 1 | 0 | 1 | 0 |
| framework libraries without handlers (aiohttp, Starlette, Flask, FastAPI, DRF, werkzeug, ...) | 0 | - | - | - |
| **total** | **35** | **30** | **5** | **0** |

**False-positive rate on the reviewed sample: 0 / 35 (0 %); 5 / 35 (14 %) are `plausible`.**  Safe variants: none of
the 44 `# SAFE` look-alikes of the new fixtures (next to 104 `# VULN` statements) is reported, and in the bundled apps the four `safe_variants` findings that remain (`argv` list form, allow-list
guard, state gate, regex-constrained token) are `plausible`/TP-by-flow and are *rejected by the verifier*
(`skipped` / `not-reproduced`, see 10.4), exactly like the same shapes in the Flask fixtures that the old engine
reported already.  The Rust core cannot be at "zero reported" on
those without path sensitivity.

| # | location | rule | source | class | note |
|---|---|---|---|---|---|
| 1 | rr_cases `aiohttp_app.py:48` | PY103 | `http-query:host` `self.request.query.get(...)` | TP | `web.View` method, route from the `@routes.view` class decorator |
| 2 | rr_cases `aiohttp_app.py:71` | LOG741 | `http-header:X-User` `request.headers.get(...)` | TP | header value written to the log |
| 3 | rr_cases `aiohttp_app.py:77` | PY103 | `http-cookie:job` `request.cookies.get(...)` | TP | the fixture documented it as a request source the rules did not know |
| 4 | rr_cases `django_views.py:118` | PY103 | `http-cookie:theme` `request.COOKIES.get(...)` | TP |  |
| 5 | rr_cases `django_views.py:124` | PY103 | `http-header:HTTP_USER_AGENT` `request.META.get(...)` | TP |  |
| 6 | rr_cases `drf_views.py:26` | PY103 | `http-path:scan_id` URL variable `scan_id` | TP | `APIView` registered under `api/scan/` and `api/scan/<str:scan_id>/` |
| 7 | rr_cases `drf_views.py:63` | PY103 | `http-path:name` URL variable `name` | TP | `@api_view` function, `<str:name>` |
| 8 | Django `contrib/admindocs/views.py:436` | PATH813 | `http-path:template` `self.kwargs["template"]` | plausible | `<path:template>` flows through `Path(safe_join(dir, template)).read_text()`; `safe_join` confines it |
| 9 | apps `aiohttp/cmd_basic` `app.py:17` | PY103 | `http-query:host` `request.query.get("host", "localhost")` | TP |  |
| 10 | apps `aiohttp/cmd_class_server` `server.py:18` | PY103 | `http-query:host` `request.query.get("host", "localhost")` | TP |  |
| 11 | apps `aiohttp/cmd_class_server` `views.py:9` | PY103 | `http-form:target` `await self.request.post()` | TP |  |
| 12 | apps `aiohttp/cmd_factory` `app.py:18` | PY103 | `http-form:file_name` `await request.post()` | TP |  |
| 13 | apps `aiohttp/cmd_main_capture` `server.py:14` | PY103 | `http-query:name` `request.query.get("name", "world")` | TP |  |
| 14 | apps `aiohttp/cmd_package` `shop/api/tools.py:8` | PY103 | `http-query:host` `request.query["host"]` | TP |  |
| 15 | apps `aiohttp/cmd_routetable` `app.py:69` | PY103 | `http-query:tag` `self.request.query.get("tag", "all")` | TP |  |
| 16 | apps `aiohttp/cmd_routetable` `app.py:74` | PY103 | `http-json:title` `await self.request.json()` | TP |  |
| 17 | apps `aiohttp/multi_app` `svc_a/app.py:7` | PY103 | `http-query:x` `request.query.get("x", "")` | TP |  |
| 18 | apps `aiohttp/multi_app` `svc_b/app.py:7` | PY103 | `http-query:x` `request.query.get("x", "")` | TP |  |
| 19 | apps `aiohttp/safe_variants` `app.py:23` | PY102 | `http-query:host` `request.query.get("host", "localhost")` | plausible | list-form `subprocess.run([...host])`: argument injection, no shell |
| 20 | apps `aiohttp/safe_variants` `app.py:31` | PY103 | `http-query:host` `request.query.get("host", "localhost")` | plausible | allow-list guard before the sink (not modelled) |
| 21 | apps `aiohttp/safe_variants` `app.py:44` | PY103 | `http-query:host` `request.query.get("host", "")` | TP | gated by `request.app.get("debug_enabled")` (application state); still reachable |
| 22 | apps `aiohttp/safe_variants` `app.py:55` | OPEN1149 | `http-query:host` `request.query.get("host", "")` | plausible | token extracted with `re.search(r"pys[a-z0-9]{8,}", host)` (character-constrained) |
| 23 | apps `django/cmd_basic` `shop/views.py:22` | PY103 | `http-path:name` `name` | TP |  |
| 24 | apps `django/cmd_basic` `shop/views.py:45` | PY103 | `http-header:X-Trace-Target` `request.headers.get("X-Trace-Target", "localhost")` | TP |  |
| 25 | apps `django/cmd_package` `api/views.py:65` | PY103 | `http-path:token` `token` | TP |  |
| 26 | apps `django/cmd_package` `api/views.py:73` | PY103 | `http-body:host` `request.data["host"]` | TP |  |
| 27 | apps `fastapi/cmd_starlette` `app.py:16` | PY103 | `http-query:host` `request.query_params.get("host", "localhost")` | TP |  |
| 28 | apps `fastapi/cmd_starlette` `app.py:22` | PY103 | `http-path:name` `request.path_params["name"]` | TP |  |
| 29 | apps `fastapi/cmd_starlette` `app.py:32` | PY103 | `http-json:cmd` `await request.json()` | TP |  |
| 30 | apps `fastapi/register_shapes` `main.py:17` | PY103 | `http-query:name` `name` | TP |  |
| 31 | apps `flask/cmd_methodview` `app.py:27` | PY103 | `http-json:name` `request.json` | TP |  |
| 32 | apps `flask/cmd_methodview` `app.py:36` | PY103 | `http-any:host` `request.values.get("host", "localhost")` | TP |  |
| 33 | crAPI workshop `mechanic/views.py:398` | OPEN1149 | `http-query:filename` `request.query_params.get('filename')` | plausible | `validate_filename()` allow-list + `abspath` before `open` (the fixed variant of the lab) |
| 34 | crAPI workshop `merchant/views.py:87` | SSRF_001 | `http-body` `request.data` | TP | the lab's server-side request forgery (`request_data["mechanic_api"]`) |
| 35 | crAPI workshop `shop/views.py:388` | PY101 | `http-body:coupon_code` `request.data` | TP | the lab's SQL injection (`coupon_request_body["coupon_code"]` concatenated) |

### 10.3 What the reviews changed (tuning log)

| round | finding of the review | change |
|---|---|---|
| 1 | 44 additions in the bundled apps, 20 of them started at rule-defined sources (`request.args.get` inline in a call argument, keyword argument, `or` default) | **rule-owned chains** are not reads of the model (section 3) |
| 1 | `HttpResponseRedirect(self.request.path.replace(...))` in Django's `contrib/auth` | the URL (`path`, `url`, `host`, ...) is not an input attribute |
| 1 | `os.system("echo " + shlex.quote(host))` reported in aiohttp `safe_variants` (the same shape in `flask/safe_shlex` is an old-engine finding) | additive findings are re-checked with inline sanitizers / numeric coercions removed |
| 2 | 8 additions in Django that started at `yaml.load` / had no resolved source (`contrib/sitemaps`, `flatpages`, `serializers`): the request model had made files and functions eligible for analysis that the established filters skip | **layered analysis** (section 5.2); `test_large_project_keeps_the_established_file_filter` |
| 3 | 9 `redirect('/taskManager/' + project_id)` findings in the Django training app, `project_id` constrained to `\d+` by the route; `render(... vuln_id ...)` with `[a-z\-]+` | URL variables with an inert constraint (`int/uuid/slug`, `\d+`, `[a-z\-]+`, annotated `int`) are not input, for seeds and for `match_info`/`view_args`/`self.kwargs` reads |
| 3 | crAPI path finding attributed to `request.data` of another handler (a call-site taint of a function named `get`) | a read in the expression is always a candidate explanation (rule-rooted chains still outrank it) |
| 3 | flatpages/defaultfilters findings with an unresolved source | an additive finding must be explained by a request-rooted chain, otherwise it is not reported |

### 10.4 End to end (aiohttp adapter)

`tests/integration/test_e2e_aiohttp_command.py`: 15 passed, 0 skipped.  Its real-scanner variant used to skip ("the
scanner reports no aiohttp taint flows"); it now runs and verifies.  Running every aiohttp fixture app through
real-scanner descriptors -> aiohttp adapter -> local sandbox: `cmd_basic`, `cmd_class_server`, `cmd_routetable`,
`cmd_factory`, `cmd_main_capture`, `cmd_package` (3 of 4; `shop/admin.py` is behind the auth middleware ->
`not-reproduced`), `multi_app` (`svc_a` verified), `safe_variants` (`argv` -> `skipped`, `allowlisted` and `gated`
-> `not-reproduced`).  One inconsistency belongs to the adapter, not to the scanner: `multi_app/svc_b/app.py:7`
(`run`, route `/run_b` in the descriptor) ends `skipped no-route` because the adapter cannot tell the two
`run` handlers of the two applications apart.

### 10.5 Performance

Interleaved A/B, 5 rounds, median of the Rust core time (`run_scan`, the AST front end is unchanged), old engine
(F2) vs new engine, same machine, same corpora:

| corpus | core A (old) | core B (new) | delta |
|---|---|---|---|
| vllm (253 MB of AST JSON, the large local corpus) | 13.31 s | 13.14 s | -1.2 % |
| Django | 6.91 s | 7.18 s | +3.9 % |
| pip | 1.23 s | 1.23 s | +0.2 % |
| setuptools | 0.50 s | 0.50 s | +1.4 % |

(`total` including the Python AST front end: +5.0 % / +2.3 % / +2.1 % / -0.6 %; the front end is identical code,
the difference is measurement noise.  The machine was shared with other jobs during this run - load average 15 -
which is why the earlier, quieter run of a slightly older build, +2.4 % / +1.4 % / -0.4 % / +2.7 % on the same
corpora, is the better estimate of the steady-state cost: **between -1 % and +4 %, inside the +5 % budget**.)

The model costs nothing for projects that mention no web framework (one cached check), and for framework projects
only the functions with request evidence pay for the entry inference (cached per function).

