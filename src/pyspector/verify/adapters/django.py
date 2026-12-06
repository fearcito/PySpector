"""Django (+ Django REST Framework) adapter: static discovery and request construction.

Discovery (``discover``) is **purely static**: files are parsed with :mod:`ast`, nothing is imported or
executed on the host.  The heavy lifting lives in helper modules of this package:

* :mod:`._django_symbols`  - parsed modules, name/import resolution, class MROs, settings values;
* :mod:`._django_inputs`   - request inputs of handlers (``request.GET/POST/FILES/body/data``, forms,
  serializers, kwargs), auth hints, allowed methods;
* :mod:`._django_urls`     - ``ROOT_URLCONF`` walk (``path``/``re_path``/``include``, class-based views,
  DRF routers and viewsets) -> route table;
* :mod:`._django_launch`   - generated settings override (ALLOWED_HOSTS, sqlite under a writable dir, CSRF
  disabled ONLY to deliver the verification request), build-time ``migrate``, ``runserver`` / project
  gunicorn command, single-file launcher.

Detection recognises ``manage.py`` / settings modules / ``INSTALLED_APPS`` / ``urlpatterns`` / ``django``
(and ``djangorestframework``) imports and dependencies, and does *not* claim Flask / FastAPI / aiohttp
projects.  Database engines other than sqlite yield ``DbInfo(external=True)`` so the engine reports
``needs-external-database``.

Invariants: no repository code is executed by this module; every path in the result is POSIX and
project-relative; ``build_request`` is deterministic; failures to understand a construct degrade to
"not discovered" rather than raising.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import dataclasses
import posixpath
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._django_launch import plan_launch
from pyspector.verify.adapters._django_urls import DjangoModel, regex_to_path
from pyspector.verify.adapters.base import AppModel, Detection, FrameworkAdapter, RouteSpec
from pyspector.verify.models import RequestSpec

#: Other web frameworks; their presence without Django imports means "not a Django project".
_OTHER_FRAMEWORKS = ("flask", "fastapi", "starlette", "aiohttp", "tornado", "bottle", "sanic", "quart", "falcon",
                     "pyramid", "cherrypy", "litestar")
_SETTING_NAMES = ("INSTALLED_APPS", "ROOT_URLCONF", "MIDDLEWARE", "DATABASES")
_NAMED_GROUP = re.compile(r"\(\?P<(\w+)>(?:[^()]|\([^()]*\))*\)")
_ANGLE = re.compile(r"<(?:[^<>:]*:)?([^<>]+)>")


class DjangoAdapter(FrameworkAdapter):
    """Django / DRF (static discovery, generated launch plan, native request strategies)."""

    name = "django"

    # -- detection -----------------------------------------------------------------------------
    @staticmethod
    def _scan_file(path: Path) -> Tuple[bool, bool, bool, Set[str]]:
        """``(imports django, has Django project signals, imports rest_framework, other frameworks imported)``
        of one file, decided on the AST (strings and comments never count)."""
        text = C.read_text(path)
        if text is None:
            return False, False, False, set()
        lowered = text.lower()
        if "django" not in lowered and "rest_framework" not in lowered and not any(fw in lowered for fw in _OTHER_FRAMEWORKS):
            return False, False, False, set()
        tree = C.parse_python(path)
        if tree is None:
            return False, False, False, set()
        imports_django = signals = drf = False
        others: Set[str] = set()
        for node in ast.walk(tree):
            names: List[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top == "django":
                    imports_django = True
                elif top == "rest_framework":
                    drf = True
                elif top in _OTHER_FRAMEWORKS:
                    others.add(top)
        if imports_django or drf:
            for node in tree.body:
                if isinstance(node, ast.Assign):
                    for t in node.targets:
                        if isinstance(t, ast.Name) and (t.id in _SETTING_NAMES or t.id == "urlpatterns"):
                            signals = True
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                        and node.target.id in _SETTING_NAMES + ("urlpatterns",):
                    signals = True
            if not signals and path.name in ("manage.py", "wsgi.py", "asgi.py"):
                signals = True
            if not signals and "settings.configure" in text:
                signals = True
        return imports_django, signals, drf, others

    @staticmethod
    def _manage_dirs(root: Path, files: Sequence[Path]) -> Set[str]:
        out: Set[str] = set()
        for path in files:
            if path.name == "manage.py":
                text = C.read_text(path) or ""
                if "django" in text.lower():
                    out.add(posixpath.dirname(C.rel_posix(path, root)) or ".")
        return out

    def detect_all(self, project_root: Path) -> List[Detection]:
        root = Path(project_root).resolve()
        files = C.iter_python_files(root)
        manage_dirs = self._manage_dirs(root, files)
        by_dir: Dict[str, Dict[str, Any]] = {}
        other_fw_dirs: Dict[str, Set[str]] = {}
        dir_cache: Dict[str, str] = {}

        def app_dir_of(rel: str) -> str:
            parent = posixpath.dirname(rel)
            if parent in dir_cache:
                return dir_cache[parent]
            parts = [p for p in parent.split("/") if p]
            found: Optional[str] = None
            while True:
                candidate = "/".join(parts) or "."
                if candidate in manage_dirs:
                    found = candidate
                    break
                if not parts:
                    break
                parts.pop()
            dir_cache[parent] = found if found is not None else C.find_app_root(root, rel)
            return dir_cache[parent]

        for path in files:
            rel = C.rel_posix(path, root)
            imports_django, signals, drf, others = self._scan_file(path)
            app_dir = app_dir_of(rel)
            if imports_django or drf:
                info = by_dir.setdefault(app_dir, {"files": [], "signals": 0, "drf": False})
                info["files"].append(rel)
                info["signals"] += 1 if signals else 0
                info["drf"] = info["drf"] or drf
            for fw in others:
                other_fw_dirs.setdefault(app_dir, set()).add(fw)
        found: List[Detection] = []
        dep_cache: Dict[str, C.DependencyInfo] = {}

        def deps_for(app_dir: str) -> C.DependencyInfo:
            if app_dir not in dep_cache:
                dep_cache[app_dir] = C.collect_dependencies(root, app_dir)
            return dep_cache[app_dir]

        for app_dir, info in sorted(by_dir.items()):
            deps = deps_for(app_dir)
            evidence = ["import django in %s" % ", ".join(sorted(info["files"])[:3])]
            confidence = 0.6
            if app_dir in manage_dirs:
                confidence += 0.2
                evidence.append("manage.py in %s" % (app_dir if app_dir != "." else "project root"))
            if info["signals"]:
                confidence += 0.15
                evidence.append("settings / urlpatterns / project entry points in %d file(s)" % info["signals"])
            if deps.has("django"):
                confidence += 0.05
                evidence.append("django in dependencies (%s)" % ", ".join(deps.sources[:2]))
            if info["drf"] or deps.has("djangorestframework"):
                evidence.append("djangorestframework (rest_framework) in use")
            found.append(Detection(adapter=self.name, confidence=round(min(confidence, 1.0), 3), evidence=evidence,
                                   app_dir=app_dir))
        candidate_dirs = {"."} | manage_dirs | set(dir_cache.values())
        for app_dir in sorted(candidate_dirs):
            if app_dir in by_dir:
                continue
            deps = deps_for(app_dir)
            if (deps.has("django") or deps.has("djangorestframework")) and not other_fw_dirs.get(app_dir) and not any(
                    deps.has(fw) for fw in ("flask", "fastapi", "starlette", "aiohttp", "tornado", "sanic")):
                found.append(Detection(adapter=self.name, confidence=0.4,
                                       evidence=["django in dependencies (%s)" % ", ".join(deps.sources[:2])],
                                       app_dir=app_dir))
        return sorted(found, key=lambda d: (-d.confidence, d.app_dir.count("/"), d.app_dir))

    def detect(self, project_root: Path) -> Optional[Detection]:
        found = self.detect_all(project_root)
        return found[0] if found else None

    # -- discovery -----------------------------------------------------------------------------
    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        root = Path(project_root).resolve()
        app_dir = detection.app_dir if detection.app_dir else "."
        deps = C.collect_dependencies(root, app_dir)
        hints = C.collect_launch_hints(root, app_dir)
        env_hints = [h.env["DJANGO_SETTINGS_MODULE"] for h in hints if h.env.get("DJANGO_SETTINGS_MODULE")]
        model = DjangoModel(root, app_dir, env_hints)
        notes: List[str] = []
        try:
            model.load()
            routes = model.routes()
        except RecursionError:      # pathologically nested source: degrade, never crash the engine
            routes = []
            notes.append("analysis-aborted: expression nesting too deep")
        notes.extend(model.notes)
        if not routes:
            notes.append("no-routes-discovered")
        if model.settings is None and model.configure_mod is None:
            notes.append("no-settings-module-found")
        if any(r.extras.get("csrf_protect") for r in routes):
            notes.append("csrf-protect-decorator: some views use @csrf_protect; the generated launch neutralises "
                         "CSRF checks ONLY to deliver the verification request")
        python_version = C.detect_python_version(root, app_dir, deps)
        databases = C.detect_databases(root, app_dir, deps, model.symbols.files)
        public = [(r.path, r.methods, r.handler_qualname) for r in routes if r.auth_required is not True]
        health = C.pick_health_path(public)
        plan = plan_launch(model, root, app_dir, deps, hints, databases, python_version, health)
        notes.extend(plan.notes)
        for db in databases:
            if db.external:
                notes.append("external-database: %s (%s)" % (db.kind, db.detail or ""))
        notes = list(dict.fromkeys(notes))                      # de-duplicate, keeping the first occurrence
        entrypoint = None
        if model.root_urlconfs:
            name = model.symbols.index.module_name(model.root_urlconfs[0].path)
            entrypoint = "%s:urlpatterns" % (name or model.root_urlconfs[0].rel)
        return AppModel(framework=self.name, project_root=str(root), app_dir=app_dir, routes=routes,
                        launch=plan.primary, health_path=health, databases=databases, python_version=python_version,
                        entrypoint=entrypoint, notes=notes, alt_launches=plan.alternatives)

    # -- route resolution ----------------------------------------------------------------------
    @staticmethod
    def _norm_route_path(path: Optional[str]) -> str:
        p = (path or "").strip()
        p = _NAMED_GROUP.sub(r"<\1>", p)
        p = _ANGLE.sub(r"<\1>", p)
        p = p.lstrip("^").rstrip("$")
        if not p.startswith("/"):
            p = "/" + p
        if len(p) > 1:
            p = p.rstrip("/")
        return p

    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The route whose handler contains the finding (or, failing that, whose helper function does).

        Score: containment of ``file:line`` in the handler span 100 (+20 when the enclosing function name
        matches), in a helper called by the handler 50 minus 5 per call depth; ties are broken by
        agreement with the descriptor's own ``entry.route`` (path +30, methods +10), then shortest path.
        Handlers inherited from framework classes (``implied`` routes) are attributed to the project class:
        only the hook methods the framework calls for that HTTP method / action (``form_valid`` for POST,
        ``perform_create`` for ``create`` ...) count, as helpers.  Without containment, an
        ``entry.route`` handler or path match is accepted (score 20)."""
        routes = app.routes
        if not routes:
            return None
        file_path = descriptor.file_path or (descriptor.sink.location.file if descriptor.sink else "")
        line = (descriptor.sink.location.line if descriptor.sink and descriptor.sink.location.line else 0) \
            or descriptor.line_number
        func = (descriptor.sink.function if descriptor.sink else None) or ""
        func_last = func.split(".")[-1] if func else ""
        entry_route = descriptor.entry.route if descriptor.entry else None
        entry_path = self._norm_route_path(entry_route.path) if entry_route and entry_route.path else ""
        scored: List[Tuple[float, RouteSpec]] = []
        for r in routes:
            score = 0.0
            if r.file and file_path and C.paths_match(r.file, file_path) and r.line and line \
                    and r.line <= line <= (r.end_line or r.line) and not r.extras.get("implied"):
                score = 100.0
                if func and (r.handler_qualname == func or r.handler == func_last):
                    score += 20
            else:
                best = 0.0
                for helper in r.extras.get("helpers", []):
                    hf, _hq, hl, he, depth = helper
                    if file_path and line and C.paths_match(hf, file_path) and hl <= line <= he:
                        best = max(best, 50.0 - 5 * depth)
                score = best
            if score == 0 and entry_route is not None:
                handler_match = bool(entry_route.handler and entry_route.handler in (r.handler, r.handler_qualname)
                                     and (not entry_route.location or C.paths_match(r.file, entry_route.location.file)))
                path_match = bool(entry_path and self._norm_route_path(r.path) == entry_path)
                if handler_match or path_match:
                    score = 20.0
            if score <= 0:
                continue
            if entry_path:
                rp = self._norm_route_path(r.path)
                if rp == entry_path:
                    score += 30
                elif rp.endswith(entry_path):
                    score += 20
            if entry_route is not None and entry_route.methods and set(entry_route.methods) & set(r.methods):
                score += 10
            scored.append((score, r))
        if not scored:
            return None
        scored.sort(key=lambda sr: (-sr[0], len(sr[1].path), sr[1].path, sr[1].methods))
        return scored[0][1]

    # -- request strategies ----------------------------------------------------------------------
    @staticmethod
    def _source_name(descriptor: FindingDescriptor) -> Optional[str]:
        src = descriptor.source
        if src is None:
            for spec in descriptor.required_inputs:
                if spec.role == "tainted":
                    return spec.name
            return None
        if src.name:
            return src.name
        m = re.search(r"\[\s*['\"]([^'\"]+)['\"]\s*\]|\.(?:get|getlist|pop)\(\s*['\"]([^'\"]+)['\"]", src.expression or "")
        if m:
            return m.group(1) or m.group(2)
        for spec in descriptor.required_inputs:
            if spec.role == "tainted":
                return spec.name
        return None

    def _tainted_name(self, route: RouteSpec, descriptor: FindingDescriptor, variant: str) -> str:
        want_loc = {"multipart": "form", "body": "body"}.get(variant, variant)
        name = self._source_name(descriptor)
        if name:
            if route.input(name) is not None:
                return name
            for p in route.params:
                if p.location == "json" and p.name.split("/")[-1] == name:
                    return p.name
            return name
        converters = route.extras.get("path_converters") or {}
        if variant == "path":
            for p in route.params:
                if p.location == "path" and C.path_param_accepts_text(
                        C.PathParam(p.name, converters.get(p.name, p.type_hint or "str"))):
                    return p.name
        for p in route.params:
            if p.location == want_loc or (variant == "multipart" and p.location in ("form", "file")):
                return p.name
        return "input"

    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        """Ordered strategies: the one matching the finding's source kind first, then the other
        locations from which the handler reads the same input, filtered to what the route can take
        (body variants need POST/PUT/PATCH/DELETE; ``path`` needs a text-accepting converter).  DRF
        ``request.data`` inputs accept both JSON and form encodings."""
        kind = descriptor.source.kind if descriptor.source else None
        name = self._source_name(descriptor)
        body_method = any(m in C.BODY_METHODS for m in route.methods) or not route.methods
        read_locs: List[str] = []
        if name:
            for p in route.params:
                if p.name == name or (p.location == "json" and p.name.split("/")[-1] == name):
                    read_locs.append(p.location)
            if name in (route.extras.get("data_names") or []) or any(
                    n.split("/")[-1] == name for n in (route.extras.get("data_names") or [])):
                read_locs.extend(["json", "form"])
        loc_to_variant = {"query": "query", "form": "form", "json": "json", "header": "header", "cookie": "cookie",
                          "path": "path", "file": "multipart", "body": "body"}
        primary: List[str] = []
        data_route = bool(route.extras.get("data_names"))
        if kind == "http-query":
            primary = ["query"]
        elif kind == "http-form":
            primary = ["multipart", "form"] if route.body_kind == "multipart" else ["form"]
        elif kind == "http-json":
            primary = ["json"]
        elif kind == "http-path":
            primary = ["path"]
        elif kind == "http-header":
            primary = ["header"]
        elif kind == "http-cookie":
            primary = ["cookie"]
        elif kind == "http-file":
            primary = ["multipart"]
        elif kind == "http-body":
            primary = ["json"] if route.body_kind == "json" else ["form"] if route.body_kind in ("form", "multipart") \
                else ["body"]
        elif kind == "http-any":
            primary = ["json", "form", "query"] if data_route else ["query", "form"]
        ordered = list(primary)
        if kind in ("http-json", "http-form") and data_route and name in [n.split("/")[-1] for n in
                                                                           (route.extras.get("data_names") or [])]:
            for v in ("json", "form"):                  # DRF accepts either encoding for request.data
                if v not in ordered:
                    ordered.append(v)
        for loc in read_locs:
            v = loc_to_variant.get(loc)
            if v and v not in ordered:
                ordered.append(v)
        if not ordered:
            ordered = ["query"]
            if route.body_kind == "json":
                ordered.append("json")
            elif route.body_kind in ("form", "multipart"):
                ordered.append("form")
            elif route.body_kind == "raw":
                ordered.append("body")
            if any(p.location == "path" for p in route.params):
                ordered.append("path")
        converters = route.extras.get("path_converters") or {}
        out: List[str] = []
        for v in ordered:
            if v in ("form", "json", "multipart", "body") and not body_method:
                continue
            if v == "path":
                target = name if name and route.input(name, "path") is not None else None
                params = [p for p in route.params if p.location == "path" and (target is None or p.name == target)]
                if not any(C.path_param_accepts_text(C.PathParam(p.name, converters.get(p.name, p.type_hint or "str")))
                           for p in params):
                    continue
            if v not in out:
                out.append(v)
        return out

    @staticmethod
    def _prefill_regex_groups(route: RouteSpec, tainted: str, variant: str) -> RouteSpec:
        """Replace ``re_path`` named groups other than the tainted one by a sample string that matches
        their regex (the generic benign-value helper only knows digit-like patterns)."""
        template = route.path
        changed = False
        for p in C.parse_path_params(template, "django"):
            if not p.converter.startswith("regex:") or (variant == "path" and p.name == tainted):
                continue
            sample = regex_to_path(p.converter[6:])
            if sample:
                template = template.replace(p.token, sample, 1)
                changed = True
        return dataclasses.replace(route, path=template) if changed else route

    @staticmethod
    def _taints_filename(descriptor: FindingDescriptor) -> bool:
        """Is the attacker-controlled part the uploaded file's *name* (``request.FILES['f'].name``)?"""
        texts = [(descriptor.source.expression if descriptor.source else "") or "",
                 (descriptor.sink.argument.expression if descriptor.sink and descriptor.sink.argument else "") or ""]
        for text in texts:
            if "filename" in text.lower():
                return True
        kind = descriptor.source.kind if descriptor.source else None
        return kind == "http-file" and any(re.search(r"\.name\b", t) for t in texts)

    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor,
                      value: str, variant: str) -> RequestSpec:
        """Carry ``value`` in the tainted input via ``variant``; siblings get benign (or schema-valid) values.

        See :func:`pyspector.verify.adapters.common.assemble_request`."""
        if variant not in ("query", "form", "json", "path", "header", "cookie", "multipart", "body"):
            raise ValueError("unknown request variant %r" % (variant,))
        name = self._tainted_name(route, descriptor, variant)
        inputs: List[InputSpec] = list(route.params)
        known = {(p.name, p.location) for p in inputs}
        for extra in descriptor.required_inputs:
            if extra.role != "tainted" and (extra.name, extra.location) not in known:
                inputs.append(extra)
        effective = self._prefill_regex_groups(route, name, variant)
        return C.assemble_request(effective, tainted_name=name, variant=variant, value=value, path_syntax="django",
                                  inputs=inputs,
                                  tainted_is_filename=self._taints_filename(descriptor))


ADAPTER = DjangoAdapter()
