# Rust core regression fixtures

Purpose-built web-handler sources that pin what the Rust core reports. They are **data**, never
imported or executed, and they are never scanned in place: the scanner's default exclusions skip
`*/tests/fixtures/*`, and the taint engine skips paths that look like test files. The tests in
`tests/unit/test_rust_semantics_*.py` read them and feed the content to `run_scan` through
`python_files_data` using **relative** names (`flask_app.py`, ...).

| file | framework | what it exercises |
|---|---|---|
| `flask_app.py` | Flask | `@app.route/get/post`, blueprints (`url_prefix`, `register_blueprint`), `add_url_rule`, `MethodView`, helper-function and class-method flows; os.system / subprocess shell, eval/exec, `render_template_string`, pickle/yaml, SQL `execute`, `open`, `requests`/`urllib` SSRF, `redirect`, `Markup`, `logging`, `getattr`/`setattr`, `str.format`, `create(password=...)` |
| `fastapi_app.py` | FastAPI / Starlette | `APIRouter` prefixes and `include_router`, path/query/header/cookie/form/body-model parameters, `Depends` auth, Starlette `Route`/`Mount` handlers |
| `django_views.py` | Django | function views, `require_*`/`login_required`/`permission_required`, `mark_safe`, cursor SQL, `HttpResponseRedirect`, `render` |
| `django_cbv.py` | Django | class-based views, `LoginRequiredMixin`, `TemplateView.get_context_data` |
| `drf_views.py` | DRF | `APIView` (`permission_classes`), `ViewSet` + `@action`, `@api_view` |
| `django_urls.py` | Django | `path()`/`re_path()`/`include(router.urls)` mapping the files above (scanned together with them) |
| `aiohttp_app.py` | aiohttp | `RouteTableDef`, `add_get/add_post/add_route`, `web.get(...)`, class-based `web.View`, `request.query/post()/json()/match_info` |

Rules for editing:

* **Do not reflow.** The expected `(rule_id, line)` sets in `test_rust_semantics_regression.py` and the
  line numbers in the payload tests are pinned. Add new handlers at the *end* of a file.
* Method names are unique inside a file on purpose: the engine keys functions by `file::name`, so two
  methods with the same name in one file shadow each other (that is existing engine behaviour, and
  the `test_rust_semantics_regression` sets document it).
* Several handlers are deliberate **negative cases** (untainted data, sinks the rules do not model,
  request sources the rules do not know such as `request.COOKIES.get`); they must stay unreported.
* The expected sets were recorded with the engine *before* the semantic layer existed. A difference
  means detection changed, not that the expectation should be refreshed.
