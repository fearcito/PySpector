"""Operator ``safe-deserialization`` (family ``deserialization``).

Replaces loaders that can execute attacker-chosen code with ones that cannot, when the data contract allows::

    yaml.load(text, Loader=yaml.Loader)   ->  yaml.safe_load(text)
    yaml.load_all(f, yaml.FullLoader)     ->  yaml.safe_load_all(f)
    pickle.loads(blob)                    ->  _restricted_unpickle(blob, ((__name__, "Profile"),))
    dill.load(fh)                         ->  _restricted_unpickle(fh)
    jsonpickle.decode(text)               ->  json.loads(text)

What each rewrite assumes (never guessed - the operator refuses when it cannot establish it)
    * **YAML** - the documents are plain data.  The project (every ``*.yml``/``*.yaml``/``*.yaml.*`` file
      and every non-test ``.py`` file) must not contain ``!!python/`` tags; a custom ``Loader=`` class is
      never replaced (it may be a safe subclass or not); a loader that is already safe is not touched.
    * **pickle / dill** - the payload is data plus, at most, instances of classes that are *statically
      visible*: (a) the recipe parameter ``allowed_classes`` and/or (b) classes of the same module that the
      file itself pickles (``pickle.dumps(Profile(...))``, also inside literal containers); or, with none of
      those, (c) the loaded value is only used as plain data (subscripted, iterated, compared, formatted,
      passed to ``len``/``str``/``jsonify``...), in which case only builtin data types are allowed.  The
      restricted unpickler (``pickle.Unpickler.find_class`` override) refuses every other global, which is
      what ``__reduce__`` gadgets need.  A small set of inert data classes (``set``, ``frozenset``,
      ``bytearray``, ``complex``, ``_codecs.encode`` (how protocols 0-2 spell ``bytes``),
      ``collections.OrderedDict``, ``datetime.*``, ``decimal.Decimal``, ``uuid.UUID``) is always permitted.  ``pickle.loads`` keyword options (``encoding``, ``errors``,
      ``fix_imports``, ``buffers``) are not supported: such calls are refused.
    * **jsonpickle** - the text is plain JSON used as data (same usage check): ``json.loads`` then returns
      the same dictionaries/lists; ``py/object``/``py/reduce`` tags are no longer interpreted.
    * **json mode** (``wire_format=json``, recipe-selectable; ``pickle``/``dill``/``marshal``/``jsonpickle``)
      - the recipe asserts that the wire format already is JSON-like; the usage check still has to pass.
    * ``marshal`` has no restricted loader and its format is not JSON: refused unless ``wire_format=json``.

Parameters (typed, recipe-selectable)
    ``wire_format``      ``auto`` (default) or ``json``.
    ``allowed_classes``  ``["package.module.ClassName", ...]`` permitted by the restricted unpickler.

Refuses for ``*args``/``**kwargs``, unsupported options, custom YAML loaders, already-safe loaders, python
tags in project YAML, unknown pickle contracts, and when the dangerous argument is not the data argument.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.operators.path_confine import StaticEnv, tidy_helpers_at_top
from pyspector.fix import param_policy
from pyspector.fix.registry import validate_params

OPERATOR_ID = "safe-deserialization"

UNPICKLE_HELPER = "_restricted_unpickle"
UNPICKLE_SOURCE = '''def _restricted_unpickle(source, allowed=()):
    """Unpickle ``source`` (bytes or a binary file) refusing every global that is not explicitly allowed."""
    import io
    import pickle
    import sys

    permitted = {
        (module, name)
        for module in ("builtins", "__builtin__")
        for name in ("set", "frozenset", "bytearray", "complex")
    }
    permitted.update({
        ("_codecs", "encode"), ("collections", "OrderedDict"), ("datetime", "datetime"), ("datetime", "date"),
        ("datetime", "time"), ("datetime", "timedelta"), ("datetime", "timezone"), ("decimal", "Decimal"),
        ("uuid", "UUID"),
    })
    permitted.update(tuple(item) for item in allowed)

    class _Unpickler(pickle.Unpickler):
        def find_class(self, module, name):
            if (module, name) in permitted:
                return super().find_class(module, name)
            # a class pickles under the module that defines it (pathlib.Path is pathlib._local.Path since
            # Python 3.13): allowed when an allowed name already resolves to that very object; nothing new is
            # imported for it
            for allowed_module, allowed_name in permitted:
                if allowed_name == name and module.startswith(allowed_module + ".") and module in sys.modules:
                    target = getattr(sys.modules.get(allowed_module), allowed_name, None)
                    if target is not None and getattr(sys.modules[module], name, None) is target:
                        return target
            raise pickle.UnpicklingError("global %s.%s is not allowed" % (module, name))

    stream = source if hasattr(source, "read") else io.BytesIO(source)
    return _Unpickler(stream).load()
'''

_YAML_UNSAFE_LOADERS = frozenset({
    "yaml.Loader", "yaml.UnsafeLoader", "yaml.FullLoader", "yaml.loader.Loader", "yaml.loader.UnsafeLoader",
    "yaml.loader.FullLoader", "yaml.CLoader", "yaml.CUnsafeLoader", "yaml.CFullLoader", "yaml.cyaml.CLoader",
    "yaml.cyaml.CUnsafeLoader", "yaml.cyaml.CFullLoader",
})
_YAML_SAFE_LOADERS = frozenset({
    "yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader", "yaml.loader.SafeLoader",
    "yaml.loader.BaseLoader", "yaml.cyaml.CSafeLoader", "yaml.cyaml.CBaseLoader",
})
#: qualified call -> (kind, replacement attribute, takes a Loader argument, data keyword)
_CALLS: Dict[str, Tuple[str, str, bool, str]] = {
    "yaml.load": ("yaml", "safe_load", True, "stream"),
    "yaml.load_all": ("yaml", "safe_load_all", True, "stream"),
    "yaml.unsafe_load": ("yaml", "safe_load", False, "stream"),
    "yaml.unsafe_load_all": ("yaml", "safe_load_all", False, "stream"),
    "yaml.full_load": ("yaml", "safe_load", False, "stream"),
    "yaml.full_load_all": ("yaml", "safe_load_all", False, "stream"),
    "pickle.loads": ("pickle", "", False, "data"),
    "pickle.load": ("pickle", "", False, "file"),
    "_pickle.loads": ("pickle", "", False, "data"),
    "_pickle.load": ("pickle", "", False, "file"),
    "dill.loads": ("pickle", "", False, "str"),
    "dill.load": ("pickle", "", False, "file"),
    "jsonpickle.decode": ("jsonpickle", "", False, "string"),
    "jsonpickle.unpickler.decode": ("jsonpickle", "", False, "string"),
    "marshal.loads": ("marshal", "", False, "bytes"),
    "marshal.load": ("marshal", "", False, "file"),
}
_FILE_LIKE = frozenset({"pickle.load", "_pickle.load", "dill.load", "marshal.load"})
_PRODUCERS = frozenset({"pickle.dumps", "pickle.dump", "_pickle.dumps", "_pickle.dump", "dill.dumps", "dill.dump"})

_CLASS_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\.[A-Za-z_][A-Za-z0-9_]*$")
_DATA_FUNCS = frozenset({
    "len", "str", "repr", "list", "dict", "tuple", "set", "sorted", "sum", "min", "max", "any", "all", "bool",
    "print", "isinstance", "enumerate", "zip", "reversed", "int", "float", "flask.jsonify", "json.dumps",
    "json.dump", "pprint.pprint",
})
_DATA_METHODS = frozenset({"get", "items", "keys", "values", "copy", "setdefault", "update", "pop", "append",
                           "count", "index"})
_IGNORED_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", "__pycache__", ".tox", ".venv", "venv", "env",
                           ".pyspector_cache", "site-packages"})
_TEST_DIRS = frozenset({"tests", "test"})
_MAX_SCAN_FILES = 4000
_MAX_SCAN_BYTES = 1_000_000


# --------------------------------------------------------------------------------------------
# project facts
# --------------------------------------------------------------------------------------------

def yaml_python_tags_in(root: Path) -> Optional[str]:
    """Relative path of the first project file that uses ``!!python/`` YAML tags (data files everywhere,
    ``.py`` files outside test directories), or ``None``."""
    seen = 0
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
        rel_dir = Path(dirpath).relative_to(root).parts
        in_tests = any(part in _TEST_DIRS for part in rel_dir)
        for name in sorted(filenames):
            lower = name.lower()
            is_yaml = lower.endswith((".yml", ".yaml")) or ".yaml." in lower or ".yml." in lower
            is_py = lower.endswith(".py") and not in_tests and not lower.startswith("test_") \
                and not lower.endswith("_test.py")
            if not (is_yaml or is_py):
                continue
            seen += 1
            if seen > _MAX_SCAN_FILES:
                return None
            path = Path(dirpath) / name
            try:
                if path.stat().st_size > _MAX_SCAN_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "!!python/" in text or "!python/" in text:
                return path.relative_to(root).as_posix()
    return None


def _is_data_use(parsed: cstutil.ParsedSource, node: cst.CSTNode) -> bool:
    """True when the value of ``node`` is only used as plain data at this occurrence."""
    parent = parsed.parent_of(node)
    if parent is None:
        return False
    if isinstance(parent, cst.Subscript):
        return parent.value is node
    if isinstance(parent, cst.Attribute):
        grand = parsed.parent_of(parent)
        return parent.value is node and parent.attr.value in _DATA_METHODS \
            and isinstance(grand, cst.Call) and grand.func is parent
    if isinstance(parent, cst.Arg):
        call = parsed.parent_of(parent)
        if not isinstance(call, cst.Call) or parent.keyword is not None or parent.star:
            return False
        name = parsed.imported_name(call.func)
        if name is None and isinstance(call.func, cst.Name) and parsed.is_builtin(call.func):
            name = call.func.value
        return name in _DATA_FUNCS
    if isinstance(parent, cst.FormattedStringExpression):
        return True
    if isinstance(parent, (cst.Comparison, cst.ComparisonTarget)):
        return True
    if isinstance(parent, cst.UnaryOperation) and isinstance(parent.operator, cst.Not):
        return True
    if isinstance(parent, (cst.For, cst.CompFor)):
        return parent.iter is node
    if isinstance(parent, cst.Element):
        tup = parsed.parent_of(parent)
        binop = parsed.parent_of(tup) if tup is not None else None
        return isinstance(tup, cst.Tuple) and isinstance(binop, cst.BinaryOperation) \
            and isinstance(binop.operator, cst.Modulo) and binop.right is tup \
            and cstutil.literal_value(binop.left) is not None
    if isinstance(parent, cst.BinaryOperation) and isinstance(parent.operator, cst.Modulo):
        return parent.right is node and cstutil.literal_value(parent.left) is not None
    return False


def data_only_usage(parsed: cstutil.ParsedSource, call: cst.Call) -> bool:
    """True when the loaded value is used only as plain data (see :func:`_is_data_use`)."""
    assign = parsed.parent_of(call)
    if isinstance(assign, cst.Assign) and len(assign.targets) == 1 and isinstance(assign.targets[0].target, cst.Name) \
            and assign.value is call:
        name = assign.targets[0].target
        try:
            assignments = list(parsed.scope_of(name)[name.value])
        except Exception:
            return False
        if len(assignments) != 1:
            return False
        return all(_is_data_use(parsed, ref.node) for ref in assignments[0].references)
    return _is_data_use(parsed, call)


# --------------------------------------------------------------------------------------------
# pickle producers (the classes the file itself serialises)
# --------------------------------------------------------------------------------------------

def _produced_classes(env: StaticEnv, expr: cst.BaseExpression, out: List[str], depth: int = 0) -> bool:
    """Collect module-level class names instantiated in ``expr``; ``False`` when some part is unknown."""
    parsed = env.parsed
    if depth > 6:
        return False
    if isinstance(expr, (cst.Integer, cst.Float, cst.SimpleString, cst.FormattedString, cst.ConcatenatedString,
                         cst.Imaginary)):
        return True
    if isinstance(expr, cst.Name):
        if expr.value in ("None", "True", "False"):
            return True
        bound = env.binding_value(expr)
        return bound is not None and _produced_classes(env, bound, out, depth + 1)
    if isinstance(expr, (cst.List, cst.Tuple, cst.Set)):
        return all(isinstance(el, cst.Element) and _produced_classes(env, el.value, out, depth + 1)
                   for el in expr.elements)
    if isinstance(expr, cst.Dict):
        return all(isinstance(el, cst.DictElement) and _produced_classes(env, el.key, out, depth + 1)
                   and _produced_classes(env, el.value, out, depth + 1) for el in expr.elements)
    if isinstance(expr, cst.Call) and isinstance(expr.func, cst.Name):
        try:
            assigns = list(parsed.scope_of(expr.func)[expr.func.value])
        except Exception:
            return False
        if len(assigns) == 1 and isinstance(getattr(assigns[0], "node", None), cst.ClassDef) \
                and isinstance(parsed.parent_of(assigns[0].node), cst.Module):
            if expr.func.value not in out:
                out.append(expr.func.value)
            return True
    return False


def visible_producer_classes(env: StaticEnv) -> Tuple[bool, List[str]]:
    """``(any producer seen, classes)`` over the ``pickle.dumps``-style calls of the file; a producer with an
    argument of unknown type makes the answer ``(False, [])`` (nothing can be concluded)."""
    found = False
    classes: List[str] = []
    for call, _span in env.parsed.calls():
        if env.parsed.imported_name(call.func) not in _PRODUCERS:
            continue
        found = True
        if not call.args or call.args[0].star or call.args[0].keyword is not None:
            return False, []
        if not _produced_classes(env, call.args[0].value, classes):
            return False, []
    return found, classes


# --------------------------------------------------------------------------------------------
# the operator
# --------------------------------------------------------------------------------------------

def _unsafe_call_count(parsed: cstutil.ParsedSource) -> int:
    return sum(1 for call, _ in parsed.calls() if parsed.imported_name(call.func) in _CALLS
               and not _inside_helper(parsed, call))


def _inside_helper(parsed: cstutil.ParsedSource, node: cst.CSTNode) -> bool:
    cur: Optional[cst.CSTNode] = parsed.parent_of(node)
    while cur is not None:
        if isinstance(cur, cst.FunctionDef) and cur.name.value == UNPICKLE_HELPER:
            return True
        cur = parsed.parent_of(cur)
    return False


class SafeDeserialization(FixOperator):
    id = OPERATOR_ID
    families = ("deserialization",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "wire_format": {"type": "string", "enum": ["auto", "json"], "default": "auto",
                            "description": "json: the data is already JSON-like; load it with json (the usage "
                                           "check still has to pass)"},
            "allowed_classes": {"type": "array",
                                "items": {"type": "string", "minLength": 3, "maxLength": 200},
                                "maxItems": 64,
                                "description": "package.module.Class names the restricted unpickler may build"},
        },
        "additionalProperties": False,
    }
    priority = 70

    def describe(self) -> str:
        return ("Use a loader that cannot run code: yaml.safe_load, a restricted Unpickler with a class allowlist, "
                "or json when the data contract is JSON-like")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)
        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col,
                                       lambda c: parsed.imported_name(c.func) in _CALLS)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        qualified = parsed.imported_name(call.func)
        assert qualified is not None
        kind, replacement, takes_loader, data_kw = _CALLS[qualified]
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: its options cannot be inspected", self.id)
        arg = ctx.descriptor.sink.argument
        if arg.receiver or (arg.index not in (None, 0) and arg.keyword is None) \
                or (arg.keyword is not None and arg.keyword not in (data_kw, "data", "stream", "file")):
            raise NoSafeFix("the dangerous argument is not the serialized data (argument 0)", self.id)

        info: Dict[str, Any] = {"parsed": parsed, "call": call, "qualified": qualified, "kind": kind,
                                "replacement": replacement, "file_like": qualified in _FILE_LIKE,
                                "env": StaticEnv(parsed)}
        data_pos = self._data_argument(call, data_kw)
        info["data_pos"] = data_pos
        if kind == "yaml":
            self._match_yaml(ctx, call, qualified, takes_loader, info)
        elif kind == "pickle":
            if len(call.args) != 1:
                raise NoSafeFix("unsupported options on %s (only the data argument is handled)" % qualified, self.id)
            producers, classes = visible_producer_classes(info["env"])
            info["producers"], info["producer_classes"] = producers, classes
            info["data_only"] = data_only_usage(parsed, call)
        else:
            if len(call.args) != 1:
                raise NoSafeFix("unsupported options on %s (only the data argument is handled)" % qualified, self.id)
            info["data_only"] = data_only_usage(parsed, call)
        return Match(operator=self.id, file=ctx.file, node=call,
                     description="replace %s by a loader that cannot run code" % qualified, info=info)

    def _data_argument(self, call: cst.Call, data_kw: str) -> int:
        positional = cstutil.positional_args(call)
        kws = cstutil.keyword_args(call)
        if positional:
            return 0
        for name in (data_kw, "data", "stream", "file", "string"):
            if name in kws:
                return kws[name][0]
        raise NoSafeFix("the call has no data argument", self.id)

    def _match_yaml(self, ctx: MatchContext, call: cst.Call, qualified: str, takes_loader: bool,
                    info: Dict[str, Any]) -> None:
        parsed = ctx.parsed
        kws = cstutil.keyword_args(call)
        positional = cstutil.positional_args(call)
        allowed_kw = {"stream", "Loader"} if takes_loader else {"stream"}
        extra = set(kws) - allowed_kw
        if extra or len(positional) > (2 if takes_loader else 1):
            raise NoSafeFix("unsupported arguments on %s: %s" % (qualified, ", ".join(sorted(extra)) or "positional"),
                            self.id)
        loader_pos: Optional[int] = None
        loader_expr: Optional[cst.BaseExpression] = None
        if takes_loader:
            if len(positional) == 2:
                loader_pos = 1
                loader_expr = positional[1].value
                if "Loader" in kws:
                    raise NoSafeFix("the Loader is passed twice", self.id)
            elif "Loader" in kws:
                loader_pos, loader_expr = kws["Loader"][0], kws["Loader"][1].value
        if loader_expr is not None:
            name = parsed.imported_name(loader_expr)
            if name in _YAML_SAFE_LOADERS:
                raise NoSafeFix("the loader %s is already safe" % name, self.id)
            if name not in _YAML_UNSAFE_LOADERS:
                raise NoSafeFix("the Loader is not a known unsafe yaml loader (a custom loader is never replaced)",
                                self.id)
        tagged = yaml_python_tags_in(ctx.project_root)
        if tagged is not None:
            raise NoSafeFix("the project's YAML data uses python tags (%s): safe_load would reject it" % tagged,
                            self.id)
        info["loader_pos"] = loader_pos
        try:
            info["import_plan"] = cstutil.plan_module_import(parsed, "yaml", call)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        kind: str = info["kind"]
        notes: List[str] = []
        module: cst.Module
        helper_names: Tuple[str, ...] = ()
        wire_json = params["wire_format"] == "json"
        if kind == "yaml":
            module, notes = self._apply_yaml(match, parsed, call, info)
        elif wire_json or kind == "jsonpickle":
            module, notes = self._apply_json(match, parsed, call, info, wire_json)
        elif kind == "pickle":
            module, notes = self._apply_pickle(match, parsed, call, info, params)
            helper_names = (UNPICKLE_HELPER,)
        else:
            raise NoSafeFix("marshal has no restricted loader and its format is not JSON (use wire_format=json if "
                            "the data already is)", self.id)
        if helper_names:
            module = tidy_helpers_at_top(module, helper_names)
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    # -- yaml ----------------------------------------------------------------------------------
    def _apply_yaml(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call, info: Dict[str, Any]
                    ) -> Tuple[cst.Module, List[str]]:
        plan: cstutil.ImportPlan = info["import_plan"]
        func = call.func
        replacement = info["replacement"]
        if isinstance(func, cst.Attribute):
            new_func: cst.BaseExpression = func.with_changes(attr=cst.Name(replacement))
        else:
            new_func = cstutil.attribute_node(plan.local_name, replacement)
        args = list(call.args)
        if info["loader_pos"] is not None:
            args = cstutil.remove_arg(args, info["loader_pos"])
        module = cstutil.replace_node(parsed.module, call, call.with_changes(func=new_func, args=args))
        if plan.needs_insert:
            module = cstutil.add_module_import(module, "yaml")
        return module, ["%s -> yaml.%s: python-specific tags (!!python/...) are rejected with ConstructorError"
                        % (info["qualified"], replacement)]

    # -- json ----------------------------------------------------------------------------------
    def _apply_json(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call, info: Dict[str, Any],
                    wire_json: bool) -> Tuple[cst.Module, List[str]]:
        if not info["data_only"]:
            raise NoSafeFix("the loaded value is not used as plain data: the data contract is not JSON-like", self.id)
        try:
            plan = cstutil.plan_module_import(parsed, "json", call)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        attr = "load" if info["file_like"] else "loads"
        new_call = call.with_changes(func=cstutil.attribute_node(plan.local_name, attr))
        module = cstutil.replace_node(parsed.module, call, new_call)
        if plan.needs_insert:
            module = cstutil.add_module_import(module, "json")
        why = "the recipe states the wire format is JSON" if wire_json else "jsonpickle text is JSON"
        return module, ["%s -> json.%s (%s): object tags are no longer interpreted, the value is plain data"
                        % (info["qualified"], attr, why)]

    # -- pickle --------------------------------------------------------------------------------
    def _apply_pickle(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call, info: Dict[str, Any],
                      params: Dict[str, Any]) -> Tuple[cst.Module, List[str]]:
        given = list(dict.fromkeys(params.get("allowed_classes") or []))
        bad = [c for c in given if not _CLASS_PATH_RE.match(c)]
        if bad:
            raise NoSafeFix("allowed class %r is not a dotted module.Class path" % bad[0], self.id)
        for entry in given:
            problem = param_policy.class_problem(entry)
            if problem:
                raise NoSafeFix("allowed class refused: %s" % problem, self.id)
        local = list(info["producer_classes"])
        producers_only_data = bool(info["producers"]) and not local
        if not (given or local or info["data_only"] or producers_only_data):
            raise NoSafeFix("the expected classes are not statically visible (no allowed_classes, no visible "
                            "pickle.dumps of this module's classes) and the loaded value is not used as plain data",
                            self.id)
        elements: List[cst.Element] = []
        for name in local:
            elements.append(cst.Element(cst.Tuple(elements=[
                cst.Element(cst.Name("__name__"), comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
                cst.Element(cstutil.string_node(name, '"', parsed.encoding))])))
        for path in given:
            module_name, _, cls = path.rpartition(".")
            elements.append(cst.Element(cst.Tuple(elements=[
                cst.Element(cstutil.string_node(module_name, '"', parsed.encoding),
                            comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
                cst.Element(cstutil.string_node(cls, '"', parsed.encoding))])))
        data_arg = call.args[0].with_changes(keyword=None, equal=cst.MaybeSentinel.DEFAULT)   # the helper takes it positionally
        new_args = [data_arg]
        if elements:
            elements = [e.with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
                        for e in elements[:-1]] + [elements[-1].with_changes(
                            comma=cst.Comma() if len(elements) == 1 else cst.MaybeSentinel.DEFAULT)]
            new_args = [data_arg.with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
                        cst.Arg(value=cst.Tuple(elements=elements))]
        new_call = cst.Call(func=cst.Name(UNPICKLE_HELPER), args=new_args, lpar=call.lpar, rpar=call.rpar)
        module = cstutil.replace_node(parsed.module, call, new_call)
        try:
            module = cstutil.add_module_function(module, UNPICKLE_SOURCE)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        classes = [("this module", c) for c in local] + [("allowed_classes", c) for c in given]
        notes = ["%s -> %s: only builtin data types%s may be unpickled; every other global raises "
                 "pickle.UnpicklingError" % (info["qualified"], UNPICKLE_HELPER,
                                             (" and " + ", ".join(c for _, c in classes)) if classes else "")]
        return module, notes

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        before, after = _unsafe_call_count(ctx.parsed), _unsafe_call_count(new_parsed)
        if after >= before:
            return ["the number of unsafe deserialization calls did not decrease (%d -> %d)" % (before, after)]
        return []


OPERATOR = SafeDeserialization()
