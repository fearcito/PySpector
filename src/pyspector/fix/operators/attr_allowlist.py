"""Operator ``dynamic-attribute-allowlist`` (family ``dynamic-attribute``).

Stops request data from choosing which attribute ``getattr`` / ``setattr`` / ``delattr`` / ``hasattr``
reaches::

    setattr(profile, field, value)   ->  _safe_setattr(("nickname", "bio"), profile, field, value)
    getattr(cfg, key, "n/a")         ->  _safe_getattr(ALLOWED_FIELDS, cfg, key, "n/a")
    hasattr(obj, name)               ->  _safe_hasattr(None, obj, name)          (policy=public-names)

Where the allowlist comes from (never guessed)
    1. the recipe parameter ``allowed`` (attribute names), or
    2. exactly one visible module-level ``list``/``tuple``/``set``/``frozenset`` of identifier strings with a
       telling name (``ALLOWED_FIELDS``, ``PUBLIC_ATTRS``, ``EDITABLE``...), or
    3. the data attributes of the class of the object, when the object is a name bound once to
       ``SomeClass(...)`` and ``SomeClass`` is a plain class of the same module (no bases other than
       ``object``): class-level assignments/annotations, ``self.<name> = ...`` in its methods,
       properties and ``__slots__``; methods and ``_private`` names are not included, and privilege-looking
       names (``is_admin``, ``role``, ``password``, ``token``...) are left out unless
       ``exclude_sensitive`` is ``false``.
    ``policy=public-names`` instead only forbids names that are not strings or that start with ``_``
    (dunder and private attributes): that stops traversals like ``__class__.__init__.__globals__`` but does
    NOT stop the selection among public attributes, so it is never chosen automatically.

    A name outside the policy behaves like a missing attribute for ``getattr`` (the default is returned, or
    ``AttributeError``) and ``hasattr`` (``False``); ``setattr``/``delattr`` raise ``AttributeError``.

Parameters (typed, recipe-selectable)
    ``policy``             ``auto`` (default; allowlist or refuse), ``allowlist`` or ``public-names``.
    ``allowed``            attribute names (identifiers) - wins over inference.
    ``exclude_sensitive``  drop privilege-looking names from a class-derived allowlist (default ``true``).

Refuses when no allowlist can be established under ``policy=auto``/``allowlist`` (the object is a namespace
built from request data, a dict-backed settings object, a parameter...), when two candidate constants
exist, when the class has bases (inherited attributes are unknown), when the dangerous argument is the
object rather than the name, for constant names, for ``*args``/``**kwargs``, and when the allowlist would
be empty.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.operators.import_allowlist import module_collections
from pyspector.fix.operators.path_confine import StaticEnv, tidy_helpers_at_top
from pyspector.fix.registry import validate_params

OPERATOR_ID = "dynamic-attribute-allowlist"

POLICY_HELPER = "_attr_name_allowed"
SINKS = ("getattr", "setattr", "delattr", "hasattr")
HELPERS = {name: "_safe_" + name for name in SINKS}

POLICY_SOURCE = '''def _attr_name_allowed(name, allowed):
    """True when ``name`` may select an attribute: listed in ``allowed``, or (no list) a public name."""
    if not isinstance(name, str):
        return False
    if allowed is None:
        return not name.startswith("_")
    return name in allowed
'''

HELPER_SOURCES = {
    "getattr": '''def _safe_getattr(allowed, obj, name, *default):
    """``getattr`` that treats an attribute name outside the policy as missing."""
    if _attr_name_allowed(name, allowed):
        return getattr(obj, name, *default)
    if default:
        return default[0]
    raise AttributeError("attribute %r is not accessible" % (name,))
''',
    "hasattr": '''def _safe_hasattr(allowed, obj, name):
    """``hasattr`` that answers ``False`` for an attribute name outside the policy."""
    return _attr_name_allowed(name, allowed) and hasattr(obj, name)
''',
    "setattr": '''def _safe_setattr(allowed, obj, name, value):
    """``setattr`` that refuses an attribute name outside the policy."""
    if not _attr_name_allowed(name, allowed):
        raise AttributeError("attribute %r may not be set" % (name,))
    setattr(obj, name, value)
''',
    "delattr": '''def _safe_delattr(allowed, obj, name):
    """``delattr`` that refuses an attribute name outside the policy."""
    if not _attr_name_allowed(name, allowed):
        raise AttributeError("attribute %r may not be deleted" % (name,))
    delattr(obj, name)
''',
}

_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_HINT_RE = re.compile(r"(ALLOW|FIELD|ATTR|PUBLIC|WRITABLE|EDITABLE|SETTABLE|COLUMN|PROPERT|WHITELIST|EXPOSED)", re.I)
_SENSITIVE_RE = re.compile(
    r"^(is_)?(admin|administrator|staff|superuser|root|su)$|^(role|roles|permission|permissions|perms|groups|"
    r"password|passwd|pwd|secret|secrets|token|tokens|api_?key|private_?key|owner|owner_id|user_id|is_active|"
    r"is_verified|verified|balance|credit|credits)$|password|secret|token",
    re.I)
_ARITY = {"getattr": (2, 3), "hasattr": (2, 2), "setattr": (3, 3), "delattr": (2, 2)}


def _sink_name(parsed: cstutil.ParsedSource, call: cst.Call) -> Optional[str]:
    func = call.func
    if isinstance(func, cst.Name) and func.value in SINKS and parsed.is_builtin(func):
        return func.value
    return None


def _inside_helper(parsed: cstutil.ParsedSource, node: cst.CSTNode) -> bool:
    cur: Optional[cst.CSTNode] = parsed.parent_of(node)
    while cur is not None:
        if isinstance(cur, cst.FunctionDef) and cur.name.value in HELPERS.values():
            return True
        cur = parsed.parent_of(cur)
    return False


def _count_raw(parsed: cstutil.ParsedSource) -> int:
    """Builtin attribute calls outside our own helpers (which legitimately delegate to the builtins)."""
    return sum(1 for call, _ in parsed.calls()
               if _sink_name(parsed, call) is not None and not _inside_helper(parsed, call))


# --------------------------------------------------------------------------------------------
# class attribute inference
# --------------------------------------------------------------------------------------------

def class_attribute_names(cls: cst.ClassDef) -> Optional[List[str]]:
    """Public data-attribute names declared by ``cls`` (``None`` when its bases make them unknowable)."""
    for base in cls.bases:
        if not (isinstance(base.value, cst.Name) and base.value.value == "object" and base.keyword is None):
            return None
    if cls.keywords:
        return None
    names: List[str] = []

    def add(name: str) -> None:
        if not name.startswith("_") and name not in names:
            names.append(name)

    slots: List[str] = []
    for stmt in cls.body.body:
        if isinstance(stmt, cst.SimpleStatementLine):
            for small in stmt.body:
                if isinstance(small, cst.Assign):
                    for target in small.targets:
                        if isinstance(target.target, cst.Name):
                            if target.target.value == "__slots__":
                                entries = _slot_names(small.value)
                                if entries is None:
                                    return None
                                slots.extend(entries)
                            else:
                                add(target.target.value)
                elif isinstance(small, cst.AnnAssign) and isinstance(small.target, cst.Name):
                    add(small.target.value)
        elif isinstance(stmt, cst.FunctionDef):
            if any(isinstance(d.decorator, cst.Name) and d.decorator.value == "property" for d in stmt.decorators):
                add(stmt.name.value)
            params = stmt.params.params
            if params and not any(isinstance(d.decorator, cst.Name) and d.decorator.value in ("staticmethod",
                                                                                              "classmethod")
                                  for d in stmt.decorators):
                for found in _self_assignments(stmt, params[0].name.value):
                    add(found)
    for name in slots:
        add(name)
    return names


def _slot_names(value: cst.BaseExpression) -> Optional[List[str]]:
    if isinstance(value, (cst.Tuple, cst.List)):
        out: List[str] = []
        for el in value.elements:
            lit = cstutil.literal_value(el.value) if isinstance(el, cst.Element) else None
            if lit is None:
                return None
            out.append(lit)
        return out
    lit = cstutil.literal_value(value)
    return None if lit is None else [lit]


def _self_assignments(func: cst.FunctionDef, self_name: str) -> List[str]:
    found: List[str] = []

    def target_names(target: cst.BaseExpression) -> None:
        if isinstance(target, cst.Attribute) and isinstance(target.value, cst.Name) \
                and target.value.value == self_name:
            found.append(target.attr.value)
        elif isinstance(target, (cst.Tuple, cst.List)):
            for el in target.elements:
                if isinstance(el, cst.Element):
                    target_names(el.value)

    class _V(cst.CSTVisitor):
        def visit_AssignTarget(self, node: cst.AssignTarget) -> None:
            target_names(node.target)

        def visit_AnnAssign(self, node: cst.AnnAssign) -> None:
            target_names(node.target)

        def visit_FunctionDef(self, node: cst.FunctionDef) -> Optional[bool]:
            return node is func   # nested functions are not part of the instance contract

    func.visit(_V())
    return found


# --------------------------------------------------------------------------------------------
# the operator
# --------------------------------------------------------------------------------------------

class DynamicAttributeAllowlist(FixOperator):
    id = OPERATOR_ID
    families = ("dynamic-attribute",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "policy": {"type": "string", "enum": ["auto", "allowlist", "public-names"], "default": "auto",
                       "description": "allowlist (visible/given) or public-names (forbid '_'-prefixed names only)"},
            "allowed": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 100},
                        "maxItems": 128, "description": "attribute names the code may select"},
            "exclude_sensitive": {"type": "boolean", "default": True,
                                  "description": "leave privilege-looking names out of a class-derived allowlist"},
        },
        "additionalProperties": False,
    }
    priority = 60
    native_preconditions = ("allowlist-derivable-from-code",)

    def describe(self) -> str:
        return ("Restrict getattr/setattr/delattr/hasattr names to an allowlist of the visible attribute names "
                "(or forbid dunder/underscore-prefixed names)")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)
        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col,
                                       lambda c: _sink_name(parsed, c) is not None)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        sink = _sink_name(parsed, call)
        assert sink is not None
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: the attribute name cannot be located", self.id)
        if any(a.keyword is not None for a in call.args):
            raise NoSafeFix("keyword arguments are not valid for %s" % sink, self.id)
        low, high = _ARITY[sink]
        if not low <= len(call.args) <= high:
            raise NoSafeFix("unexpected argument count for %s" % sink, self.id)
        arg = ctx.descriptor.sink.argument
        if arg.receiver or (arg.index is not None and arg.index != 1) or arg.keyword is not None:
            raise NoSafeFix("the dangerous argument is not the attribute name (argument 1)", self.id)
        name_expr = call.args[1].value
        env = StaticEnv(parsed)
        if cstutil.literal_value(name_expr) is not None or env.is_trusted(name_expr):
            raise NoSafeFix("the attribute name is a constant: nothing attacker-controlled to restrict", self.id)

        info: Dict[str, Any] = {"parsed": parsed, "call": call, "sink": sink, "env": env}
        info["constants"] = self._constants(env, parsed)
        info["class_names"], info["class_reason"] = self._class_names(env, parsed, call)
        return Match(operator=self.id, file=ctx.file, node=call,
                     description="restrict %s attribute names to an allowlist" % sink, info=info)

    @staticmethod
    def _constants(env: StaticEnv, parsed: cstutil.ParsedSource) -> List[Tuple[str, List[str]]]:
        found = []
        for name, entries, is_dict in module_collections(env, parsed.module):
            if is_dict or not _HINT_RE.search(name):
                continue
            if all(_IDENT_RE.match(e) for e in entries):
                found.append((name, entries))
        return found

    def _class_names(self, env: StaticEnv, parsed: cstutil.ParsedSource, call: cst.Call
                     ) -> Tuple[Optional[List[str]], str]:
        """Attribute names of the class of the object the call works on, or ``(None, why not)``."""
        obj = call.args[0].value
        if not isinstance(obj, cst.Name):
            return None, "the object is not a plain variable"
        value = env.binding_value(obj, before=call)
        if not (isinstance(value, cst.Call) and isinstance(value.func, cst.Name)):
            return None, "the object is not bound once to a call of a class of this module"
        try:
            assigns = list(parsed.scope_of(value.func)[value.func.value])
        except Exception:
            assigns = []
        if len(assigns) != 1 or not isinstance(getattr(assigns[0], "node", None), cst.ClassDef):
            return None, "%s is not a class defined once in this module" % value.func.value
        cls = assigns[0].node
        if not isinstance(parsed.parent_of(cls), cst.Module):
            return None, "the class is not defined at module level"
        names = class_attribute_names(cls)
        if names is None:
            return None, "the class has bases or keywords: inherited attributes are unknown"
        return names, ""

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        sink: str = info["sink"]
        policy: str = params["policy"]
        notes: List[str] = []

        allowed_expr: cst.BaseExpression
        derived: Optional[List[str]] = None
        derived_source = ""
        if policy == "public-names" and not params.get("allowed"):
            try:      # public-names is the floor: a derivable allowlist is strictly safer, so it wins
                derived, derived_source = self._resolve(params, info)
            except NoSafeFix:
                derived = None
        if policy == "public-names" and not params.get("allowed") and not derived:
            self._check_public_names_safe(parsed, call)
            allowed_expr = cst.Name("None")
            notes.append("only public names (no '_' prefix) may be used; selection among public attributes "
                         "is NOT restricted")
        else:
            entries, source = (derived, derived_source) if derived else self._resolve(params, info)
            if not entries:
                raise NoSafeFix("no attribute allowlist can be established: %s" % source, self.id)
            allowed_expr = self._allowed_expr(entries, source, info, parsed)
            notes.append("attribute names are restricted to %s (%d names)" % (source, len(entries)))
        helper = HELPERS[sink]
        first = cst.Arg(value=allowed_expr, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
        new_call = call.with_changes(func=cst.Name(helper), args=[first] + list(call.args))
        module = cstutil.replace_node(parsed.module, call, new_call)
        try:
            module = cstutil.add_module_function(module, HELPER_SOURCES[sink])
            module = cstutil.add_module_function(module, POLICY_SOURCE)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        module = tidy_helpers_at_top(module, (POLICY_HELPER,) + tuple(HELPERS.values()))
        notes.append({"getattr": "a name outside the policy behaves like a missing attribute (default / AttributeError)",
                      "hasattr": "a name outside the policy answers False",
                      "setattr": "a name outside the policy raises AttributeError",
                      "delattr": "a name outside the policy raises AttributeError"}[sink])
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    def _check_public_names_safe(self, parsed: cstutil.ParsedSource, call: cst.Call) -> None:
        """``public-names`` only forbids ``_``-prefixed names: every public callable stays reachable.  That is
        no fix when the object is a module / imported name (``getattr(os, name)`` reaches ``os.system``) or
        when the selected attribute is then called."""
        parent = parsed.parent_of(call)
        if isinstance(parent, cst.Call) and parent.func is call:
            raise NoSafeFix("the selected attribute is called: forbidding only underscore names leaves every "
                            "public callable reachable", self.id)
        root: cst.BaseExpression = call.args[0].value
        while isinstance(root, (cst.Attribute, cst.Subscript, cst.Call)):
            root = root.func if isinstance(root, cst.Call) else root.value
        if isinstance(root, cst.Name) and (parsed.imported_name(root) or parsed.is_builtin(root)):
            raise NoSafeFix("the object is a module or builtin (%s): forbidding only underscore names leaves "
                            "its public callables reachable" % root.value, self.id)

    def _resolve(self, params: Dict[str, Any], info: Dict[str, Any]) -> Tuple[Optional[List[str]], str]:
        given = params.get("allowed")
        if given:
            bad = [e for e in given if not _IDENT_RE.match(e)]
            if bad:
                raise NoSafeFix("allowlist entry %r is not a valid attribute name" % bad[0], self.id)
            return list(dict.fromkeys(given)), "the recipe parameter"
        constants: List[Tuple[str, List[str]]] = info["constants"]
        if len(constants) > 1:
            raise NoSafeFix("several allowlist-looking constants are visible (%s): refusing to choose"
                            % ", ".join(c[0] for c in constants), self.id)
        if constants:
            name, entries = constants[0]
            return entries, "constant %s" % name
        names = info["class_names"]
        if names is None:
            return None, "no allowlist constant is visible and %s" % info["class_reason"]
        kept = [n for n in names if not (params["exclude_sensitive"] and _SENSITIVE_RE.search(n))]
        dropped = [n for n in names if n not in kept]
        if dropped:
            info["dropped"] = dropped
        if not kept:
            return None, "the class declares no non-sensitive public data attribute"
        return kept, "the data attributes of the object's class"

    def _allowed_expr(self, entries: List[str], source: str, info: Dict[str, Any],
                      parsed: cstutil.ParsedSource) -> cst.BaseExpression:
        if source.startswith("constant "):
            name = source.split(" ", 1)[1]
            try:
                assigns = list(parsed.scope_of(info["call"])[name])
            except Exception:
                assigns = []
            if len(assigns) != 1 or type(getattr(assigns[0], "scope", None)).__name__ != "GlobalScope":
                raise NoSafeFix("the constant %s is shadowed at the call site" % name, self.id)
            return cst.Name(name)
        elements = []
        for i, entry in enumerate(entries):
            last = i == len(entries) - 1
            comma: Any = (cst.Comma() if len(entries) == 1 else cst.MaybeSentinel.DEFAULT) if last \
                else cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))
            elements.append(cst.Element(cstutil.string_node(entry, '"', parsed.encoding), comma=comma))
        return cst.Tuple(elements=elements)

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        problems: List[str] = []
        if not cstutil.module_binds(new_parsed.module, POLICY_HELPER):
            problems.append("the attribute policy helper was not added")
        before, after = _count_raw(ctx.parsed), _count_raw(new_parsed)
        if after >= before:
            problems.append("the number of unguarded attribute calls did not decrease (%d -> %d)" % (before, after))
        return problems


OPERATOR = DynamicAttributeAllowlist()
