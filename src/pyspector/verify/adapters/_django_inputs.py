"""Request-input extraction for Django / Django REST Framework handlers (static, AST only).

Given a function view or a class-based-view method this module answers: which request inputs does
the handler read, which of them are required, how is the body encoded, which other project functions
does the request reach, which literals must a sibling input equal for the handler's own validation to
pass, and which authentication hints does the handler carry.

Recognised shapes
-----------------
* containers: ``request.GET`` / ``request.query_params`` (query), ``request.POST`` (form),
  ``request.FILES`` (file), ``request.COOKIES`` (cookie), ``request.headers`` and
  ``request.META['HTTP_X_FOO']`` (header), ``request.data`` (DRF: json *or* form, recorded in
  ``data_names``), ``json.loads(request.body)`` / ``json.load(request)`` (json), raw ``request.body`` /
  ``request.read()``; ``self.request`` inside class-based views; ``self.kwargs`` / ``**kwargs`` (path);
* accesses: ``c['k']`` (required), ``c.get('k', default)`` / ``getlist`` / ``pop`` (optional), aliases
  (``data = request.POST``; ``payload = json.loads(request.body)``; ``user = payload['user']``) and
  nested JSON keys (``user/name``);
* schemas: ``Form(request.POST)`` / ``Serializer(data=request.data)`` / ``self.get_form()`` /
  ``self.get_serializer(...)`` / ``form_class`` / ``serializer_class`` contribute their declared fields
  (``required``, ``read_only``, ``default``, ``choices``, ``max_length``, model fields behind
  ``ModelForm`` / ``ModelSerializer`` ``Meta.fields``) with a value that passes each field's validation;
* helpers: project functions / ``self.method()`` calls reachable from the handler (depth <= 3) are
  followed, binding the request parameter through the call.

Invariants: static only (nothing imported or executed); total on malformed input; deterministic
output order; the analysis of one handler is cached per ``(file, qualname)``.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._django_symbols import ClassInfo, ModuleInfo, Symbols

HTTP_METHOD_NAMES = ("get", "post", "put", "patch", "delete", "head", "options", "trace")

# --------------------------------------------------------------------------------------------
# decorators
# --------------------------------------------------------------------------------------------

_AUTH_NAME = re.compile(r"(login|auth|permission|admin|staff|role|superuser|jwt|token|apikey|api_key|scope)", re.I)
_AUTH_GUARD = re.compile(r"(required|require|requires|protected|only|restrict|verify|check|needed)", re.I)
_AUTH_EXCLUDE = re.compile(r"(optional|exempt|cache|limit|csrf|rate|not_required)", re.I)
_OPEN_PERMISSIONS = ("AllowAny",)


@dataclass
class DecoratorEffects:
    """What the decorators of a view change: allowed methods, auth hints, CSRF behaviour."""

    methods: Optional[List[str]] = None
    auth: List[str] = field(default_factory=list)
    open_access: bool = False                  # AllowAny / login_not_required
    csrf_protect: bool = False
    csrf_exempt: bool = False
    api_view: bool = False

    def merge(self, other: "DecoratorEffects") -> None:
        if other.methods is not None:
            self.methods = other.methods if self.methods is None else [m for m in self.methods if m in other.methods]
        for ev in other.auth:
            if ev not in self.auth:
                self.auth.append(ev)
        self.open_access = self.open_access or other.open_access
        self.csrf_protect = self.csrf_protect or other.csrf_protect
        self.csrf_exempt = self.csrf_exempt or other.csrf_exempt
        self.api_view = self.api_view or other.api_view


def _method_list(node: Optional[ast.AST], ev: C.SafeEval) -> Optional[List[str]]:
    if node is None:
        return None
    value = ev.eval(node)
    if isinstance(value, (list, tuple, set)):
        return [str(v).upper() for v in value if isinstance(v, str)]
    if isinstance(value, str):
        return [value.upper()]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [e.value.upper() for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return None


def _class_names(node: Optional[ast.AST]) -> List[str]:
    """Last segments of a ``[IsAuthenticated, perms.IsAdminUser]`` list (``[]`` when not a literal list)."""
    out: List[str] = []
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for e in node.elts:
            inner = e
            if isinstance(e, ast.BinOp):                         # IsAuthenticated | HasKey
                continue
            if isinstance(inner, ast.Call):
                inner = inner.func
            d = C.dotted_name(inner)
            if d:
                out.append(d.split(".")[-1])
    return out


def permission_effects(names: Sequence[str], source: str) -> DecoratorEffects:
    """Effects of a DRF ``permission_classes`` / ``authentication_classes`` list of class names."""
    eff = DecoratorEffects()
    if not names:
        return eff
    if all(n in _OPEN_PERMISSIONS for n in names):
        eff.open_access = True
        return eff
    eff.auth.append("%s=[%s]" % (source, ", ".join(names)))
    return eff


def is_auth_decorator_name(name: str) -> bool:
    """Heuristic for a project-defined guard decorator (``admin_required``, ``require_login`` ...)."""
    last = name.split(".")[-1]
    if _AUTH_EXCLUDE.search(last):
        return False
    return bool(_AUTH_NAME.search(last) and _AUTH_GUARD.search(last))


def decorator_effects(symbols: Symbols, mod: ModuleInfo, decorators: Sequence[ast.expr]) -> DecoratorEffects:
    """Effects of a decorator list (Django view decorators, DRF ``api_view`` & friends,
    ``method_decorator(dec, name="dispatch")``)."""
    eff = DecoratorEffects()
    ev = symbols.consts.evaluator(mod.path)
    for dec in decorators:
        dotted, call = C.decorator_parts(dec)
        if not dotted:
            continue
        last = dotted.split(".")[-1]
        arg0 = call.args[0] if call is not None and call.args else None
        if last == "require_POST":
            eff.methods = ["POST"]
        elif last == "require_GET":
            eff.methods = ["GET"]
        elif last == "require_safe":
            eff.methods = ["GET", "HEAD"]
        elif last == "require_http_methods":
            eff.merge(DecoratorEffects(methods=_method_list(arg0, ev) or []))
        elif last == "api_view":
            eff.api_view = True
            eff.methods = _method_list(arg0, ev) if arg0 is not None else ["GET"]
            if eff.methods is not None and not eff.methods:
                eff.methods = ["GET"]
        elif last in ("login_required", "staff_member_required", "user_passes_test", "superuser_required"):
            eff.auth.append(last)
        elif last == "permission_required":
            eff.auth.append("permission_required")
        elif last == "login_not_required":
            eff.open_access = True
        elif last in ("permission_classes", "authentication_classes") and arg0 is not None:
            eff.merge(permission_effects(_class_names(arg0), last))
        elif last == "csrf_exempt":
            eff.csrf_exempt = True
        elif last == "csrf_protect":
            eff.csrf_protect = True
        elif last == "method_decorator":
            inner = []
            if arg0 is not None:
                inner = list(arg0.elts) if isinstance(arg0, (ast.List, ast.Tuple)) else [arg0]
            eff.merge(decorator_effects(symbols, mod, inner))
        elif is_auth_decorator_name(last) and last not in ("api_view",):
            eff.auth.append(last)
    return eff


def mixin_effects(names: Set[str]) -> DecoratorEffects:
    """Auth hints from class-based-view mixins."""
    eff = DecoratorEffects()
    for name in sorted(names):
        if name in ("LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin", "AccessMixin",
                    "StaffuserRequiredMixin", "SuperuserRequiredMixin"):
            eff.auth.append(name)
    return eff


# --------------------------------------------------------------------------------------------
# forms / serializers / models
# --------------------------------------------------------------------------------------------

@dataclass
class FieldSpec:
    """One declared field of a form / serializer / model."""

    name: str
    required: bool = True
    hint: Optional[str] = None                 # int|float|bool|str|uuid|slug|file|list|object
    sample: Optional[str] = None               # a value that passes the field's own validation
    nested: List["FieldSpec"] = field(default_factory=list)
    is_file: bool = False


#: field class (last segment) -> (hint, sample value that validates)
_FIELD_KINDS: Dict[str, Tuple[Optional[str], Optional[str]]] = {
    "CharField": ("str", None), "TextField": ("str", None), "SlugField": ("slug", "sample-slug"),
    "EmailField": ("str", "user@example.com"), "URLField": ("str", "https://example.com/"),
    "IntegerField": ("int", None), "BigIntegerField": ("int", None), "SmallIntegerField": ("int", None),
    "PositiveIntegerField": ("int", None), "PositiveSmallIntegerField": ("int", None),
    "PositiveBigIntegerField": ("int", None), "FloatField": ("float", None), "DecimalField": ("float", None),
    "BooleanField": ("bool", None), "NullBooleanField": ("bool", None),
    "DateField": ("str", "2024-01-01"), "DateTimeField": ("str", "2024-01-01T00:00:00"),
    "TimeField": ("str", "12:00:00"), "DurationField": ("str", "00:00:01"), "UUIDField": ("uuid", None),
    "GenericIPAddressField": ("str", "127.0.0.1"), "IPAddressField": ("str", "127.0.0.1"),
    "JSONField": ("object", None), "DictField": ("object", None), "ListField": ("list", None),
    "MultipleChoiceField": ("list", None), "TypedMultipleChoiceField": ("list", None),
    "FileField": ("file", None), "ImageField": ("file", None), "ChoiceField": ("str", None),
    "TypedChoiceField": ("str", None), "RegexField": ("str", None), "FilePathField": ("str", None),
    "ForeignKey": ("int", None), "OneToOneField": ("int", None), "PrimaryKeyRelatedField": ("int", None),
    "ModelChoiceField": ("int", None), "ManyToManyField": ("list", None), "ModelMultipleChoiceField": ("list", None),
    "SlugRelatedField": ("str", None), "ComboField": ("str", None), "SplitDateTimeField": ("str", None),
}
_READ_ONLY_FIELDS = ("SerializerMethodField", "ReadOnlyField", "HiddenField", "StringRelatedField",
                     "HyperlinkedIdentityField", "AutoField", "BigAutoField", "SmallAutoField")
_FORM_BASES = ("Form", "ModelForm", "BaseForm", "BaseModelForm", "BaseFormSet")
_SERIALIZER_BASES = ("Serializer", "ModelSerializer", "HyperlinkedModelSerializer", "BaseSerializer",
                     "ListSerializer")


def _literal(ev: C.SafeEval, node: Optional[ast.AST]) -> Any:
    return ev.eval(node) if node is not None else C.UNKNOWN


def _first_choice(value: Any) -> Optional[str]:
    """The first selectable value of a literal ``choices`` list (plain values or ``(value, label)`` pairs)."""
    if isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, (tuple, list)) and item:
                head = item[0]
                if isinstance(head, (list, tuple)):          # grouped choices: (label, [(v, l), ...])
                    for sub in (item[1] if len(item) > 1 and isinstance(item[1], (list, tuple)) else []):
                        if isinstance(sub, (tuple, list)) and sub and isinstance(sub[0], (str, int, float)) \
                                and sub[0] != "":
                            return str(sub[0])
                    continue
                if isinstance(head, (str, int, float)) and not isinstance(head, bool) and head != "":
                    return str(head)
                if isinstance(head, (list, tuple)):
                    continue
                if isinstance(item[1] if len(item) > 1 else None, (list, tuple)):
                    for sub in item[1]:
                        if isinstance(sub, (tuple, list)) and sub and sub[0] != "":
                            return str(sub[0])
            elif isinstance(item, (str, int, float)) and not isinstance(item, bool) and item != "":
                return str(item)
    if isinstance(value, dict):
        for key in value:
            if isinstance(key, (str, int, float)) and key != "":
                return str(key)
    return None


class SchemaReader:
    """Declared fields of project forms, serializers and models (static)."""

    MAX_DEPTH = 3

    def __init__(self, symbols: Symbols) -> None:
        self.symbols = symbols
        self._cache: Dict[Tuple[str, str], List[FieldSpec]] = {}

    # -- classification ---------------------------------------------------------------------
    def kind_of(self, ci: ClassInfo) -> Optional[str]:
        names = self.symbols.external_base_names(ci)
        if names & set(_SERIALIZER_BASES):
            return "serializer"
        if names & set(_FORM_BASES):
            return "form"
        return None

    # -- public -----------------------------------------------------------------------------
    def fields(self, ci: ClassInfo, depth: int = 0) -> List[FieldSpec]:
        key = ci.key
        if key in self._cache:
            return self._cache[key]
        self._cache[key] = []                                  # cycle guard
        kind = self.kind_of(ci) or "form"
        out = self._declared(ci, kind, depth) if depth <= self.MAX_DEPTH else []
        self._cache[key] = out
        return out

    # -- declared + model-derived fields ------------------------------------------------------
    def _declared(self, ci: ClassInfo, kind: str, depth: int) -> List[FieldSpec]:
        chain = self.symbols.class_chain(ci)
        declared: Dict[str, FieldSpec] = {}
        removed: Set[str] = set()
        for c in reversed(chain):                              # base classes first, subclass overrides
            ev = self.symbols.consts.evaluator(c.mod.path)
            for node in c.node.body:
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    name, value = node.targets[0].id, node.value
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                    name, value = node.target.id, node.value
                else:
                    continue
                if isinstance(value, ast.Constant) and value.value is None:
                    removed.add(name)                          # ``field = None`` removes an inherited field
                    declared.pop(name, None)
                    continue
                spec = self._field_from_call(c, ev, name, value, kind, depth)
                if spec is None:
                    if name in declared and isinstance(value, ast.Call):
                        declared.pop(name, None)
                    continue
                removed.discard(name)
                declared[name] = spec
        meta = self._meta(ci)
        ordered: List[FieldSpec] = []
        if meta is not None:
            meta_cls, meta_attrs = meta
            mev = self.symbols.consts.evaluator(meta_cls.mod.path)
            model_ci = self.symbols.resolve_class_expr(meta_cls.mod, meta_attrs.get("model"))
            model_fields = self._model_fields(model_ci, kind) if model_ci is not None else {}
            fields_value = _literal(mev, meta_attrs.get("fields"))
            exclude_value = _literal(mev, meta_attrs.get("exclude"))
            read_only = set(C.literal_str_list(_literal(mev, meta_attrs.get("read_only_fields"))))
            extra = _literal(mev, meta_attrs.get("extra_kwargs"))
            names: List[str]
            if isinstance(fields_value, (list, tuple)):
                names = [n for n in fields_value if isinstance(n, str)]
            else:
                names = list(model_fields)                      # "__all__" or unspecified
                names += [n for n in declared if n not in names]
            if isinstance(exclude_value, (list, tuple)):
                names = [n for n in names if n not in exclude_value]
            for name in names:
                if name in removed:
                    continue
                spec = declared.get(name) or model_fields.get(name)
                if spec is None or name in read_only:
                    continue
                if isinstance(extra, dict) and isinstance(extra.get(name), dict):
                    cfg = extra[name]
                    spec = FieldSpec(name=spec.name, required=spec.required, hint=spec.hint, sample=spec.sample,
                                     nested=spec.nested, is_file=spec.is_file)
                    if cfg.get("read_only") is True:
                        continue
                    if cfg.get("required") is False or "default" in cfg:
                        spec.required = False
                    elif cfg.get("required") is True:
                        spec.required = True
                ordered.append(spec)
            return ordered
        return list(declared.values())

    def _meta(self, ci: ClassInfo) -> Optional[Tuple[ClassInfo, Dict[str, ast.expr]]]:
        for c in self.symbols.class_chain(ci):
            meta = c.mod.classes.get(c.qualname + ".Meta")
            if meta is not None:
                attrs: Dict[str, ast.expr] = {}
                for m in self.symbols.class_chain(meta):
                    for k, v in m.attrs.items():
                        attrs.setdefault(k, v)
                return meta, attrs
        return None

    def _field_from_call(self, c: ClassInfo, ev: C.SafeEval, name: str, value: ast.expr, kind: str,
                         depth: int) -> Optional[FieldSpec]:
        if not isinstance(value, ast.Call):
            return None
        dotted = C.dotted_name(value.func) or ""
        last = dotted.split(".")[-1]
        if last in _READ_ONLY_FIELDS or name.startswith("_") or name in ("Meta", "objects"):
            return None
        kws = {k.arg: k.value for k in value.keywords if k.arg}
        if _literal(ev, kws.get("read_only")) is True:
            return None
        if last in _FIELD_KINDS or last.endswith("Field") or last.endswith("RelatedField"):
            hint, sample = _FIELD_KINDS.get(last, ("str", None))
            spec = FieldSpec(name=name, hint=hint, sample=sample, is_file=hint == "file")
            required = _literal(ev, kws.get("required"))
            if required is False:
                spec.required = False
            elif required is True:
                spec.required = True
            elif kind == "serializer" and "default" in kws:
                spec.required = False
            if "choices" in kws or last in ("ChoiceField", "TypedChoiceField", "MultipleChoiceField"):
                choice = _first_choice(_literal(ev, kws.get("choices") or (value.args[0] if value.args else None)))
                if choice is not None:
                    spec.sample = choice
            self._tune_length(spec, ev, kws, value)
            return spec
        sym = self.symbols.resolve(c.mod, dotted)
        if sym is not None and sym.kind == "class" and sym.cls is not None and self.kind_of(sym.cls) == "serializer":
            many = _literal(ev, kws.get("many")) is True
            nested_fields = [] if (many or depth >= self.MAX_DEPTH) else self.fields(sym.cls, depth + 1)
            spec = FieldSpec(name=name, hint="list" if many else "object", nested=nested_fields)
            if _literal(ev, kws.get("required")) is False or "default" in kws:
                spec.required = False
            return spec
        return None

    @staticmethod
    def _tune_length(spec: FieldSpec, ev: C.SafeEval, kws: Dict[str, ast.expr], call: ast.Call) -> None:
        if spec.hint not in ("str",) or spec.sample not in (None,):
            return
        max_length = _literal(ev, kws.get("max_length"))
        min_length = _literal(ev, kws.get("min_length"))
        if isinstance(max_length, int) and not isinstance(max_length, bool) and 0 < max_length < 6:
            spec.sample = "a" * max(1, min(max_length, int(min_length) if isinstance(min_length, int) else 1))
        elif isinstance(min_length, int) and not isinstance(min_length, bool) and min_length > 6:
            spec.sample = "a" * min_length

    # -- models ---------------------------------------------------------------------------------
    def _model_fields(self, model: ClassInfo, kind: str) -> Dict[str, FieldSpec]:
        out: Dict[str, FieldSpec] = {}
        for c in reversed(self.symbols.class_chain(model)):
            ev = self.symbols.consts.evaluator(c.mod.path)
            for node in c.node.body:
                if not (isinstance(node, ast.Assign) and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Call)):
                    continue
                name = node.targets[0].id
                call = node.value
                last = (C.dotted_name(call.func) or "").split(".")[-1]
                if last in _READ_ONLY_FIELDS or not (last in _FIELD_KINDS or last.endswith("Field")):
                    continue
                kws = {k.arg: k.value for k in call.keywords if k.arg}
                if _literal(ev, kws.get("primary_key")) is True and last in ("AutoField", "BigAutoField"):
                    continue
                if _literal(ev, kws.get("editable")) is False or _literal(ev, kws.get("auto_now")) is True \
                        or _literal(ev, kws.get("auto_now_add")) is True:
                    continue
                hint, sample = _FIELD_KINDS.get(last, ("str", None))
                spec = FieldSpec(name=name, hint=hint, sample=sample, is_file=hint == "file")
                blank = _literal(ev, kws.get("blank")) is True
                null = _literal(ev, kws.get("null")) is True
                has_default = "default" in kws
                spec.required = not (blank or (kind == "serializer" and (null or has_default)))
                if "choices" in kws:
                    choice = _first_choice(_literal(ev, kws.get("choices")))
                    if choice is not None:
                        spec.sample = choice
                self._tune_length(spec, ev, kws, call)
                out[name] = spec
        return out


def flatten_fields(fields: Sequence[FieldSpec], prefix: str = "") -> List[Tuple[str, FieldSpec]]:
    """``(dotted-with-slash name, spec)`` pairs; nested serializers become ``a/b`` keys."""
    out: List[Tuple[str, FieldSpec]] = []
    for f in fields:
        name = prefix + f.name
        if f.nested:
            out.extend(flatten_fields(f.nested, name + "/"))
        else:
            out.append((name, f))
    return out


# --------------------------------------------------------------------------------------------
# handler analysis
# --------------------------------------------------------------------------------------------

@dataclass
class HandlerInfo:
    """Inputs, body kind and reachable helper functions of one handler."""

    inputs: List[InputSpec] = field(default_factory=list)
    uses_json: bool = False
    uses_form: bool = False
    uses_files: bool = False
    uses_raw_body: bool = False
    uses_data: bool = False                                   # DRF ``request.data`` (json or form)
    data_names: List[str] = field(default_factory=list)
    reachable: List[Tuple[str, str, int, int, int]] = field(default_factory=list)
    choices: Dict[str, str] = field(default_factory=dict)
    auth_evidence: List[str] = field(default_factory=list)
    methods_eq: List[str] = field(default_factory=list)       # ``if request.method == 'POST'`` style
    methods_guard: List[str] = field(default_factory=list)    # ``if request.method != 'POST': deny`` style

    def body_kind(self) -> str:
        if self.uses_files:
            return "multipart"
        if self.uses_data or self.uses_json:
            return "json"
        if self.uses_form:
            return "form"
        if self.uses_raw_body:
            return "raw"
        return "none"


_REQ_ATTRS = {"GET": "query", "query_params": "query", "POST": "form", "FILES": "file", "COOKIES": "cookie",
              "headers": "header", "META": "meta", "data": "data"}
_DENY_CALLS = ("HttpResponseBadRequest", "HttpResponseForbidden", "HttpResponseNotAllowed", "HttpResponseNotFound",
               "HttpResponseServerError", "HttpResponseGone", "HttpResponseNotModified")
_DENY_RAISES = ("PermissionDenied", "Http404", "ValidationError", "ParseError", "BadRequest", "SuspiciousOperation",
                "NotAuthenticated", "AuthenticationFailed", "MethodNotAllowed", "NotFound")
_RESPONSE_CALLS = ("HttpResponse", "JsonResponse", "Response", "render", "StreamingHttpResponse")


def _meta_header_name(key: str) -> Optional[str]:
    """``HTTP_X_FOO_BAR`` -> ``X-Foo-Bar`` (``None`` for non-HTTP META keys such as ``REMOTE_ADDR``)."""
    if not key.startswith("HTTP_") or len(key) <= 5:
        return None
    return "-".join(p.capitalize() for p in key[5:].split("_") if p)


class InputAnalyzer:
    """Extract request inputs of handlers (cached); see the module docstring."""

    def __init__(self, symbols: Symbols) -> None:
        self.symbols = symbols
        self.schemas = SchemaReader(symbols)
        self._cache: Dict[Tuple[str, str, str], HandlerInfo] = {}

    # -- entry ---------------------------------------------------------------------------------
    def analyze(self, mod: ModuleInfo, fi: Optional[C.FuncInfo], cls: Optional[ClassInfo] = None,
                extras: Sequence[Tuple[ModuleInfo, C.FuncInfo, Optional[ClassInfo]]] = ()) -> HandlerInfo:
        """Analyse ``fi`` (a function view, or a method of ``cls``; ``None`` when the framework supplies
        the handler) plus ``extras`` (other methods of the same class that the framework calls on its
        behalf: ``form_valid``, ``get_queryset`` ...)."""
        key = (mod.rel, fi.qualname if fi is not None else "",
               (cls.qualname if cls is not None else "") + "|" +
               ",".join(sorted("%s:%s" % (m.rel, f.qualname) for m, f, _c in extras)))
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        info = HandlerInfo()
        self._cache[key] = info
        queue: List[Tuple[ModuleInfo, C.FuncInfo, Optional[ClassInfo], Optional[Set[str]], int]] = []
        seen: Set[Tuple[str, str]] = set()
        if fi is not None:
            queue.append((mod, fi, cls, None, 0))
            seen.add((mod.rel, fi.qualname))
        for emod, efi, ecls in extras:
            if (emod.rel, efi.qualname) not in seen:
                queue.append((emod, efi, ecls, None, 1))
                seen.add((emod.rel, efi.qualname))
        while queue and len(info.reachable) < 48:
            cmod, cfi, ccls, req_override, depth = queue.pop(0)
            info.reachable.append((cmod.rel, cfi.qualname, cfi.line, cfi.end_line, depth))
            if depth <= 2:
                self._extract(cmod, cfi, ccls, req_override, info)
            if depth < 3:
                for tmod, tfi, tcls, treq in self._called(cmod, cfi, ccls):
                    k = (tmod.rel, tfi.qualname)
                    if k not in seen:
                        seen.add(k)
                        queue.append((tmod, tfi, tcls, treq, depth + 1))
        self._finish(info)
        return info

    # -- call graph ----------------------------------------------------------------------------
    @staticmethod
    def _positional_params(fi: C.FuncInfo, skip_self: bool) -> List[str]:
        args = [a.arg for a in list(fi.node.args.posonlyargs) + list(fi.node.args.args)]
        if skip_self and args and args[0] in ("self", "cls"):
            args = args[1:]
        return args

    def _request_names(self, fi: C.FuncInfo, cls: Optional[ClassInfo], override: Optional[Set[str]]) -> Set[str]:
        if override is not None:
            names = set(override)
        else:
            params = self._positional_params(fi, cls is not None)
            names = set()
            for p in params:
                if p in ("request", "req", "_request"):
                    names.add(p)
            if not names and params and cls is None:
                names.add(params[0])
        if cls is not None:
            names.add("self.request")
        return names

    def _called(self, mod: ModuleInfo, fi: C.FuncInfo, cls: Optional[ClassInfo]
                ) -> List[Tuple[ModuleInfo, C.FuncInfo, Optional[ClassInfo], Optional[Set[str]]]]:
        out: List[Tuple[ModuleInfo, C.FuncInfo, Optional[ClassInfo], Optional[Set[str]]]] = []
        req = self._request_names(fi, cls, None)
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            target: Optional[Tuple[ModuleInfo, C.FuncInfo, Optional[ClassInfo]]] = None
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in ("self", "cls") \
                    and cls is not None:
                found = self.symbols.class_method(cls, func.attr)
                if found is not None:
                    owner, method = found
                    target = (owner.mod, method, cls)
            elif isinstance(func, (ast.Name, ast.Attribute)):
                dotted = C.dotted_name(func)
                sym = self.symbols.resolve(mod, dotted) if dotted else None
                if sym is not None and sym.kind == "func" and sym.mod is not None and sym.func is not None:
                    target = (sym.mod, sym.func, None)
                elif dotted and "." not in dotted:
                    # a function nested in the handler itself
                    nested = mod.funcs.get(fi.qualname + "." + dotted)
                    if nested is not None:
                        target = (mod, nested, None)
            if target is None or target[1].node is fi.node:
                continue
            tmod, tfi, tcls = target
            params = self._positional_params(tfi, tcls is not None)
            bound: Set[str] = set()
            for i, arg in enumerate(node.args):
                if isinstance(arg, ast.Starred):
                    break
                if (C.dotted_name(arg) or "") in req and i < len(params):
                    bound.add(params[i])
            for kw in node.keywords:
                if kw.arg and (C.dotted_name(kw.value) or "") in req:
                    bound.add(kw.arg)
            out.append((tmod, tfi, tcls, bound))
        return out

    # -- merging ---------------------------------------------------------------------------------
    @staticmethod
    def _finish(info: HandlerInfo) -> None:
        merged: Dict[Tuple[str, str], InputSpec] = {}
        for spec in info.inputs:
            key = (spec.location, spec.name)
            cur = merged.get(key)
            if cur is None:
                merged[key] = spec
                continue
            if spec.required:
                cur.required = True
            if cur.type_hint is None:
                cur.type_hint = spec.type_hint
            if cur.default is None and spec.default is not None:
                cur.default = spec.default
        json_names = [s.name for (loc, _n), s in merged.items() if loc == "json"]
        out: List[InputSpec] = []
        for (loc, name), spec in merged.items():
            if loc == "json" and any(other.startswith(name + "/") for other in json_names):
                continue                                     # intermediate object of a nested key
            out.append(spec)
        info.inputs = out

    # -- classification of request containers ----------------------------------------------------
    def _classify(self, expr: ast.AST, req: Set[str], aliases: Dict[str, Tuple[str, str]], ev: C.SafeEval
                  ) -> Optional[Tuple[str, str]]:
        """``(location, json prefix)`` of an expression that evaluates to a request container."""
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or) and expr.values:
            return self._classify(expr.values[0], req, aliases, ev)
        if isinstance(expr, ast.IfExp):
            return self._classify(expr.body, req, aliases, ev)
        if isinstance(expr, (ast.Attribute, ast.Name)):
            d = C.dotted_name(expr)
            if d:
                head, _, attr = d.rpartition(".")
                if head in req and attr in _REQ_ATTRS:
                    return (_REQ_ATTRS[attr], "")
                if "." not in d and d in aliases:
                    return aliases[d]
            return None
        if isinstance(expr, ast.Call):
            fd = C.dotted_name(expr.func) or ""
            if isinstance(expr.func, ast.Attribute):
                attr = expr.func.attr
                if attr in ("dict", "copy", "to_dict"):
                    return self._classify(expr.func.value, req, aliases, ev)
                if attr == "get" and expr.args:
                    base = self._classify(expr.func.value, req, aliases, ev)
                    key = ev.eval_str(expr.args[0])
                    if base and base[0] in ("json", "data") and key is not None:
                        return (base[0], base[1] + key + "/")
                if attr == "read" and (C.dotted_name(expr.func.value) or "") in req:
                    return None
            if fd in ("json.loads", "loads", "orjson.loads", "ujson.loads", "json.load", "simplejson.loads") and expr.args:
                arg = expr.args[0]
                d2 = C.dotted_name(arg) or ""
                if isinstance(arg, ast.Call):
                    d2 = C.dotted_name(arg.func) or ""
                    if isinstance(arg.func, ast.Attribute) and arg.func.attr in ("decode", "read"):
                        d2 = C.dotted_name(arg.func.value) or ""
                if d2 in req:                                  # json.load(request)
                    return ("json", "")
                head, _, attr = d2.rpartition(".")
                if head in req and attr in ("body", "stream"):
                    return ("json", "")
            return None
        if isinstance(expr, ast.Subscript):
            base = self._classify(expr.value, req, aliases, ev)
            key = ev.eval_str(C.subscript_slice(expr))
            if base and base[0] in ("json", "data") and key is not None:
                return (base[0], base[1] + key + "/")
            return None
        return None

    def _form_binding(self, node: ast.AST, mod: ModuleInfo, cls: Optional[ClassInfo], req: Set[str],
                      aliases: Dict[str, Tuple[str, str]], ev: C.SafeEval
                      ) -> Optional[Tuple[ClassInfo, str]]:
        """``(schema class, location)`` when ``node`` builds a form / serializer from request data."""
        if not isinstance(node, ast.Call):
            return None
        schema: Optional[ClassInfo] = None
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "self" \
                and cls is not None and func.attr in ("get_form", "get_serializer", "get_form_class",
                                                      "get_serializer_class"):
            attr = "form_class" if "form" in func.attr else "serializer_class"
            found = self.symbols.class_attr(cls, attr)
            if found is not None:
                owner, expr = found
                schema = self.symbols.resolve_class_expr(owner.mod, expr)
        else:
            schema = self.symbols.resolve_class_expr(mod, func)
        if schema is None or self.schemas.kind_of(schema) is None:
            return None
        get_helper = isinstance(func, ast.Attribute) and func.attr.startswith("get_")
        data_node: Optional[ast.AST] = None
        for kw in node.keywords:
            if kw.arg == "data":
                data_node = kw.value
        if data_node is None and node.args and not get_helper:
            data_node = node.args[0]
        kind = self.schemas.kind_of(schema)
        cont = self._classify(data_node, req, aliases, ev) if data_node is not None else None
        if cont is not None:
            loc = {"data": "json", "json": "json", "form": "form", "query": "query", "file": "form"}.get(cont[0], "form")
            return schema, loc
        if data_node is not None or get_helper:
            return schema, ("json" if kind == "serializer" else "form")
        return None

    # -- extraction -------------------------------------------------------------------------------
    def _extract(self, mod: ModuleInfo, fi: C.FuncInfo, cls: Optional[ClassInfo], req_override: Optional[Set[str]],
                 info: HandlerInfo) -> None:
        req = self._request_names(fi, cls, req_override)
        ev = self.symbols.consts.evaluator(mod.path)
        parents = C.parent_map(fi.node)
        aliases: Dict[str, Tuple[str, str]] = {}

        def is_req(dotted: str) -> bool:
            return dotted in req

        # 1. whole-container usage flags
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Attribute):
                d = C.dotted_name(node) or ""
                head, _, attr = d.rpartition(".")
                if head and is_req(head):
                    if attr == "POST":
                        info.uses_form = True
                    elif attr == "FILES":
                        info.uses_files = True
                    elif attr == "data":
                        info.uses_data = True
                    elif attr in ("body", "read", "stream"):
                        info.uses_raw_body = True
            if isinstance(node, ast.Call):
                fd = C.dotted_name(node.func) or ""
                if fd in ("json.loads", "loads", "json.load", "orjson.loads", "ujson.loads") and node.args:
                    arg = node.args[0]
                    d2 = C.dotted_name(arg) or (C.dotted_name(arg.func.value) if isinstance(arg, ast.Call)
                                                and isinstance(arg.func, ast.Attribute) else "") or ""
                    head, _, attr = d2.rpartition(".")
                    if (head and is_req(head) and attr in ("body", "stream")) or is_req(d2):
                        info.uses_json = True

        # 2. aliases (a few rounds so chains resolve)
        assigns: List[Tuple[str, ast.AST]] = []
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                assigns.append((node.targets[0].id, node.value))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                assigns.append((node.target.id, node.value))
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                assigns.append((node.target.id, node.value))
        for _ in range(3):
            changed = False
            for name, value in assigns:
                if name in aliases:
                    continue
                cls_hit = self._classify(value, req, aliases, ev)
                if cls_hit is not None:
                    aliases[name] = cls_hit
                    changed = True
            if not changed:
                break

        def hint_for(node: ast.AST) -> Optional[str]:
            parent = parents.get(id(node))
            if isinstance(parent, ast.Call) and node in parent.args:
                fn = (C.dotted_name(parent.func) or "").split(".")[-1]
                if fn in ("int", "float", "bool"):
                    return fn
                if fn == "UUID":
                    return "uuid"
                if fn == "Decimal":
                    return "float"
            return None

        accessed: List[Tuple[ast.AST, str]] = []

        def add(loc: str, name: str, required: bool, hint: Optional[str], default: Optional[str],
                node: Optional[ast.AST] = None) -> None:
            if not name:
                return
            if loc == "meta":
                header = _meta_header_name(name)
                if header is None:
                    return
                loc, name = "header", header
            if node is not None:
                accessed.append((node, name))
            if loc == "data":
                if name not in info.data_names:
                    info.data_names.append(name)
                info.uses_data = True
                loc = "json"
            info.inputs.append(InputSpec(name=name, location=loc, required=required, type_hint=hint,
                                         role="sibling", default=default))

        # 3. container accesses (in source order, so the input list reads like the handler)
        ordered = sorted((n for n in ast.walk(fi.node) if hasattr(n, "lineno")),
                         key=lambda n: (n.lineno, getattr(n, "col_offset", 0)))
        for node in ordered:
            if isinstance(node, ast.Subscript) and isinstance(getattr(node, "ctx", None), ast.Load):
                base = self._classify(node.value, req, aliases, ev)
                key = ev.eval_str(C.subscript_slice(node))
                if base and key is not None:
                    nested = base[0] in ("json", "data")
                    add(base[0], (base[1] + key) if nested else key, True, hint_for(node), None, node)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("get", "getlist", "pop", "getone") \
                    and (node.args or any(k.arg == "key" for k in node.keywords)):
                base = self._classify(node.func.value, req, aliases, ev)
                if not base:
                    continue
                key_node = node.args[0] if node.args else next(k.value for k in node.keywords if k.arg == "key")
                key = ev.eval_str(key_node)
                if key is None:
                    continue
                default_node = node.args[1] if len(node.args) > 1 else next(
                    (k.value for k in node.keywords if k.arg == "default"), None)
                default: Optional[str] = None
                if default_node is not None:
                    dv = ev.eval(default_node)
                    default = "" if dv is C.UNKNOWN else ("" if dv is None else str(dv))
                    if isinstance(dv, (dict, list)):
                        default = json.dumps(dv)
                hint = hint_for(node)
                nested = base[0] in ("json", "data")
                name = (base[1] + key) if nested else key
                add(base[0], name, False, hint if hint in ("int", "float", "bool", "uuid", "str") else None,
                    default, node)

        # 4. forms / serializers bound to request data
        for node in ordered:
            if isinstance(node, ast.Call):
                binding = self._form_binding(node, mod, cls, req, aliases, ev)
                if binding is not None:
                    schema, loc = binding
                    self._add_schema(info, schema, loc)
        if cls is not None:
            for attr, loc in (("form_class", "form"), ("serializer_class", "json")):
                found = self.symbols.class_attr(cls, attr)
                if found is not None and fi.name in ("post", "put", "patch", "form_valid", "form_invalid", "create",
                                                     "update", "partial_update", "perform_create",
                                                     "perform_update"):
                    schema = self.symbols.resolve_class_expr(found[0].mod, found[1])
                    if schema is not None and self.schemas.kind_of(schema) is not None:
                        self._add_schema(info, schema, loc)

        # 5. DRF / Django method comparisons, auth guards in the body, allowlist literals
        self._method_and_auth(fi, req, aliases, info)
        self._literal_choices(fi, accessed, parents, info)

    def _add_schema(self, info: HandlerInfo, schema: ClassInfo, loc: str) -> None:
        for name, spec in flatten_fields(self.schemas.fields(schema)):
            location = "file" if spec.is_file else loc
            if loc == "json" and spec.is_file:
                location = "json"
            info.inputs.append(InputSpec(name=name, location=location, required=spec.required,
                                         type_hint=spec.hint if spec.hint != "file" else "file", role="sibling",
                                         default=None if spec.required else ""))
            if spec.sample is not None and name not in info.choices:
                info.choices[name] = spec.sample
            if spec.is_file:
                info.uses_files = True
            elif loc == "json":
                info.uses_data = True
                if name not in info.data_names:
                    info.data_names.append(name)
            elif loc == "form":
                info.uses_form = True

    # -- methods / auth ---------------------------------------------------------------------------
    def _method_and_auth(self, fi: C.FuncInfo, req: Set[str], aliases: Dict[str, Tuple[str, str]],
                         info: HandlerInfo) -> None:
        parents = C.parent_map(fi.node)
        method_aliases: Set[str] = set()
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                d = C.dotted_name(node.value) or ""
                head, _, attr = d.rpartition(".")
                if head in req and attr == "method":
                    method_aliases.add(node.targets[0].id)
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
                left = C.dotted_name(node.left) or ""
                head, _, attr = left.rpartition(".")
                is_method = (head in req and attr == "method") or left in method_aliases
                right, op = node.comparators[0], node.ops[0]
                if is_method:
                    literals: List[str] = []
                    if isinstance(right, ast.Constant) and isinstance(right.value, str):
                        literals = [right.value.upper()]
                    elif isinstance(right, (ast.List, ast.Tuple, ast.Set)):
                        literals = [e.value.upper() for e in right.elts
                                    if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                    parent = parents.get(id(node))
                    denies = isinstance(parent, ast.If) and parent.test is node and self._denies(parent.body)
                    if isinstance(op, (ast.NotEq, ast.NotIn)) and denies:
                        info.methods_guard.extend(m for m in literals if m not in info.methods_guard)
                    else:
                        info.methods_eq.extend(m for m in literals if m not in info.methods_eq)
                # request.user.is_authenticated / is_staff guards
            if isinstance(node, ast.If):
                test = node.test
                inverted = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
                inner = test.operand if inverted else test
                d = C.dotted_name(inner) or ""
                head, _, attr = d.rpartition(".")
                user_head = head.endswith(".user") or head == "user"
                if user_head and head.rsplit(".", 1)[0] in req | {"user"} and attr in (
                        "is_authenticated", "is_staff", "is_superuser", "is_anonymous"):
                    guards = (inverted and attr != "is_anonymous") or (not inverted and attr == "is_anonymous")
                    if guards and self._denies(node.body, redirect_ok=True):
                        ev = "%s check" % d
                        if ev not in info.auth_evidence:
                            info.auth_evidence.append(ev)

    @staticmethod
    def _status_of(call: ast.Call) -> Optional[int]:
        for kw in call.keywords:
            if kw.arg == "status":
                v = kw.value
                if isinstance(v, ast.Constant) and isinstance(v.value, int):
                    return v.value
                d = C.dotted_name(v) or ""
                m = re.search(r"HTTP_(\d{3})", d)
                if m:
                    return int(m.group(1))
        return None

    def _denies(self, stmts: Sequence[ast.stmt], redirect_ok: bool = False) -> bool:
        """Does a block reject the request (raise / return an error response)?"""
        for st in stmts[:2]:
            if isinstance(st, ast.Raise):
                exc = st.exc
                name = ""
                if isinstance(exc, ast.Call):
                    name = (C.dotted_name(exc.func) or "").split(".")[-1]
                elif exc is not None:
                    name = (C.dotted_name(exc) or "").split(".")[-1]
                if not name or name in _DENY_RAISES or name.endswith(("Denied", "Error", "Exception")):
                    return True
            if isinstance(st, ast.Return):
                val = st.value
                if isinstance(val, ast.Call):
                    fn = (C.dotted_name(val.func) or "").split(".")[-1]
                    if fn in _DENY_CALLS:
                        return True
                    if fn in _RESPONSE_CALLS:
                        status = self._status_of(val)
                        if status is not None and status >= 400:
                            return True
                    if redirect_ok and fn in ("redirect", "HttpResponseRedirect", "redirect_to_login"):
                        return True
                if isinstance(val, ast.Tuple) and val.elts and isinstance(val.elts[-1], ast.Constant) \
                        and isinstance(val.elts[-1].value, int) and val.elts[-1].value >= 400:
                    return True
        return False

    # -- allowlist literals -------------------------------------------------------------------------
    def _literal_choices(self, fi: C.FuncInfo, accessed: Sequence[Tuple[ast.AST, str]],
                         parents: Dict[int, ast.AST], info: HandlerInfo) -> None:
        """Literals that a sibling input must equal for the request to pass the handler's own
        validation: ``if kind != "scan": return error`` -> ``kind="scan"`` (allowlist guards only)."""
        wrappers = ("lower", "upper", "strip", "int", "str", "float")

        def unwrap(node: ast.AST) -> ast.AST:
            cur = node
            while True:
                parent = parents.get(id(cur))
                if isinstance(parent, ast.BoolOp) or (isinstance(parent, ast.IfExp) and cur is not parent.test):
                    cur = parent
                    continue
                if isinstance(parent, ast.Call) and cur in parent.args \
                        and (C.dotted_name(parent.func) or "").split(".")[-1] in wrappers:
                    cur = parent
                    continue
                if isinstance(parent, ast.Attribute) and parent.value is cur and parent.attr in wrappers:
                    grand = parents.get(id(parent))
                    if isinstance(grand, ast.Call) and grand.func is parent:
                        cur = grand
                        continue
                return cur

        var_names: Dict[str, str] = {}
        inline: Dict[int, str] = {}
        for node, name in accessed:
            top = unwrap(node)
            parent = parents.get(id(top))
            if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name):
                var_names[parent.targets[0].id] = name
            elif isinstance(parent, ast.Compare):
                inline[id(parent)] = name
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.Compare) or len(node.ops) != 1 or len(node.comparators) != 1:
                continue
            left, right, op = node.left, node.comparators[0], node.ops[0]
            name: Optional[str] = None
            if isinstance(left, ast.Name) and left.id in var_names:
                name = var_names[left.id]
            elif id(node) in inline:
                name = inline[id(node)]
            if name is None:
                continue
            literals: List[str] = []
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(right, ast.Constant) and isinstance(right.value, str):
                literals = [right.value]
            elif isinstance(op, (ast.In, ast.NotIn)) and isinstance(right, (ast.List, ast.Tuple, ast.Set)):
                literals = [e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if not literals:
                continue
            parent = parents.get(id(node))
            if not isinstance(parent, ast.If) or parent.test is not node:
                continue
            allow_guard = isinstance(op, (ast.NotEq, ast.NotIn)) and self._denies(parent.body)
            allow_branch = isinstance(op, (ast.Eq, ast.In)) and not self._denies(parent.body)
            if allow_guard or allow_branch:
                info.choices.setdefault(name, literals[0])
