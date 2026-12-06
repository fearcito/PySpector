"""Operator ``safe-format-values`` (family ``unsafe-format``).

Makes request data a *value* of ``str.format`` instead of part of the format *string*::

    "Hi {name}: " + msg).format(name=n)    ->  ("Hi {name}: " + _escape_format_braces(msg)).format(name=n)
    html = PAGE.replace("@@BODY@@", body); html.format(title=t)
                                           ->  PAGE.replace("@@BODY@@", _escape_format_braces(body)) ...
    template.format(user=u)  (template IS request data)
                                           ->  _safe_format(template, (), {"user": u})

Strategies (``mode``)
    ``escape-braces``  The format string is built from constant text and values (``+``, f-string, ``%``,
        ``.format``, or the second-order ``CONST.replace(placeholder, value)`` whose result is formatted
        later).  Every interpolated value is wrapped in a helper that doubles ``{`` and ``}``, so the value
        formats to exactly its own text and can never open a field.  Output for values without braces is
        byte-identical; with braces it is the value itself (the safe reading of "a value").  The slot must be
        in format TEXT (not inside ``{...}``), the constant text must be a valid format string, and ``%d``
        values (integers cannot contain braces) are left alone.
    ``simple-fields``  The format string is request data as a whole.  ``X.format(*a, **k)`` /
        ``X.format_map(m)`` becomes ``_safe_format(X, (a...), {k...})``/``_safe_format(X, (), m)``, a helper
        that supports only plain fields (``{}``, ``{0}``, ``{name}``) with an optional ``!s``/``!r``/``!a``
        conversion and a small literal format spec - no attribute or index access, no nested fields - and
        looks values up exactly like ``str.format`` (same ``IndexError``/``KeyError``).
    ``safe-substitute``  Explicit opt-in only (never chosen by ``auto``): ``X.format(**kw)`` /
        ``X.format_map(m)`` becomes ``string.Template(X).safe_substitute(...)``.  The template syntax changes
        to ``$name``/``${name}``, so it is refused when any constant text of the template uses ``{}`` fields.
    ``auto`` (default) picks ``escape-braces`` for a decomposable format string and ``simple-fields`` for a
    wholly request-controlled one.

Refuses (:class:`NoSafeFix`)
    * ``str.translate`` and ``str.replace`` *search* strings: no format-values fix exists; ``replace`` whose
      result is not (only) used as a format string, is consumed by a template engine instead (use
      ``fixed-template-with-context``), or whose template text/placeholder is not statically visible;
    * the tainted data is an argument of ``format`` (a value already) - nothing to fix;
    * the value sits inside a format field, the constant text is not a valid format string, the receiver is a
      constant, the local name is reused/reassigned/not in the same block, comments would be lost;
    * ``simple-fields``: the application's own templates (constant fallbacks in the template expression) use
      attribute/index access or nested specs, which the helper rejects; ``safe-substitute``: templates using
      ``{}`` fields, positional arguments, ``*args``.

Behavioural notes (also reported in ``Edit.notes``)
    ``simple-fields`` raises ``ValueError`` for fields it does not support (``{user.__class__}``,
    ``{items[0]}``); ``safe-substitute`` leaves unknown ``$names`` in place.
"""
from __future__ import annotations

import string
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.operators.template import (
    LocalAssignment,
    insert_helper,
    module_string_constant,
    resolve_single_use,
)
from pyspector.fix.registry import validate_params

OPERATOR_ID = "safe-format-values"

ESCAPE_HELPER_NAME = "_escape_format_braces"
ESCAPE_HELPER_SOURCE = '''def _escape_format_braces(value):
    """Return ``str(value)`` with braces doubled so ``str.format`` treats it as plain text."""
    return str(value).replace("{", "{{").replace("}", "}}")
'''

SAFE_FORMAT_NAME = "_safe_format"
SAFE_FORMAT_SOURCE = '''def _safe_format(template, args, mapping):
    """``template.format(*args, **mapping)`` for plain fields only (no attribute or index access)."""
    import re
    import string
    if not isinstance(template, str):
        raise TypeError("template must be a string")
    out = []
    auto = None
    index = 0
    for literal, field, spec, conversion in string.Formatter().parse(template):
        out.append(literal)
        if field is None:
            continue
        if not re.fullmatch(r"[0-9]*|[A-Za-z_][A-Za-z0-9_]*", field):
            raise ValueError("unsupported format field %r" % field)
        if conversion not in (None, "s", "r", "a"):
            raise ValueError("unsupported format conversion %r" % conversion)
        if spec and ("{" in spec or re.search(r"[0-9]{4}", spec)):
            raise ValueError("unsupported format spec %r" % spec)
        if field == "":
            if auto is False:
                raise ValueError("cannot switch from manual field specification to automatic field numbering")
            auto = True
            value = args[index]
            index += 1
        elif field.isdigit():
            if auto:
                raise ValueError("cannot switch from automatic field numbering to manual field specification")
            auto = False
            value = args[int(field)]
        else:
            value = mapping[field]
        if conversion == "r":
            value = repr(value)
        elif conversion == "s":
            value = str(value)
        elif conversion == "a":
            value = ascii(value)
        out.append(format(value, spec or ""))
    return "".join(out)
'''

FORMAT_METHODS = ("format", "format_map")
TEMPLATE_ENGINES = (
    "flask.render_template_string", "flask.templating.render_template_string", "jinja2.Template",
    "jinja2.environment.Template", "django.template.Template", "django.template.base.Template",
)


def format_state(text: str) -> str:
    """``'text'`` | ``'field'`` | ``'error'``: where the end of ``text`` sits for ``str.format`` (``{{``/``}}``
    escapes, ``{...}`` fields with nesting, a lone ``}`` is an error)."""
    i, depth, n = 0, 0, len(text)
    while i < n:
        c = text[i]
        if depth == 0:
            if c == "{":
                if text[i + 1:i + 2] == "{":
                    i += 2
                    continue
                depth = 1
            elif c == "}":
                if text[i + 1:i + 2] == "}":
                    i += 2
                    continue
                return "error"
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1
    return "text" if depth == 0 else "field"


def _valid_format(text: str) -> bool:
    try:
        list(string.Formatter().parse(text))
    except ValueError:
        return False
    return True


def _complex_fields(text: str) -> Optional[str]:
    """Why ``text`` uses format features the simple-fields helper rejects (``None`` when it does not)."""
    try:
        fields = list(string.Formatter().parse(text))
    except ValueError:
        return None
    for _lit, field, spec, conv in fields:
        if field is None:
            continue
        if "." in field or "[" in field:
            return "attribute/index access in field {%s}" % field
        if conv not in (None, "s", "r", "a"):
            return "conversion !%s" % conv
        if spec and "{" in spec:
            return "nested format spec"
    return None


def _has_plain_fields(text: str) -> bool:
    try:
        return any(f is not None for _l, f, _s, _c in string.Formatter().parse(text))
    except ValueError:
        return False


def _string_literals(expr: cst.CSTNode) -> List[str]:
    out: List[str] = []

    class _V(cst.CSTVisitor):
        def visit_SimpleString(self, node: cst.SimpleString) -> None:
            lit = cstutil.literal_value(node)
            if lit is not None:
                out.append(lit)

        def visit_ConcatenatedString(self, node: cst.ConcatenatedString) -> bool:
            lit = cstutil.literal_value(node)
            if lit is not None:
                out.append(lit)
                return False
            return True

    expr.visit(_V())
    return out


class SafeFormatOperator(FixOperator):
    id = OPERATOR_ID
    families = ("unsafe-format",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "mode": {
                "type": "string",
                "enum": ["auto", "escape-braces", "simple-fields", "safe-substitute"],
                "default": "auto",
                "description": "how request data stops being part of the format string",
            },
        },
        "additionalProperties": False,
    }
    priority = 10

    def describe(self) -> str:
        return ("Format only values: brace-escape request data inside a constant format string, restrict a "
                "request-supplied format string to plain fields, or use string.Template.safe_substitute")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            return isinstance(call.func, cst.Attribute) and call.func.attr.value in (
                FORMAT_METHODS + ("replace", "translate"))

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        func = call.func
        assert isinstance(func, cst.Attribute)
        method = func.attr.value
        if method == "translate":
            raise NoSafeFix("a request-controlled str.translate table has no format-values fix: the table is "
                            "not a template", self.id)
        arg_info = ctx.descriptor.sink.argument
        if method in FORMAT_METHODS:
            if not arg_info.receiver and (arg_info.index is not None or arg_info.keyword is not None):
                raise NoSafeFix("the request data is an argument of format(): a value, not the format string",
                                self.id)
            return Match(operator=self.id, file=ctx.file, node=call,
                         description="str.%s on a request-controlled format string" % method,
                         info={"parsed": parsed, "call": call, "method": method, "kind": "format"})
        # str.replace: second-order injection when the result is formatted later
        if arg_info.index == 0 and not arg_info.receiver:
            raise NoSafeFix("the request data is the str.replace SEARCH string: there is no format string to "
                            "protect", self.id)
        return Match(operator=self.id, file=ctx.file, node=call,
                     description="str.replace result used as a format string",
                     info={"parsed": parsed, "call": call, "method": "replace", "kind": "replace"})

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        try:
            return self._apply(match, params)
        except cst.CSTValidationError as exc:       # an unexpected tree shape: refuse, never emit broken code
            raise NoSafeFix("the rewritten tree is not valid: %s" % str(exc).splitlines()[0], self.id)

    def _apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        mode = str(params["mode"])
        if info["kind"] == "replace":
            if mode not in ("auto", "escape-braces"):
                raise NoSafeFix("mode %r does not apply to a str.replace sink" % mode, self.id)
            return self._apply_replace(match, parsed, call)
        func = call.func
        assert isinstance(func, cst.Attribute)
        template = func.value
        if cstutil.literal_value(template) is not None or (
                isinstance(template, cst.Name) and module_string_constant(parsed, template) is not None):
            raise NoSafeFix("the format string is a constant: it is not request-controlled", self.id)
        decomposed, why = self._decompose(parsed, template)
        if mode == "auto":
            mode = "escape-braces" if decomposed is not None else "simple-fields"
        if mode == "escape-braces":
            if decomposed is None:
                raise NoSafeFix("the format string cannot be decomposed (%s): there is nothing constant to "
                                "protect" % why, self.id)
            return self._apply_escape(match, parsed, decomposed)
        if mode == "simple-fields":
            return self._apply_simple_fields(match, parsed, call, template, info["method"])
        return self._apply_substitute(match, parsed, call, template, info["method"], decomposed)

    # -- template resolution -----------------------------------------------------------------
    def _decompose(self, parsed: cstutil.ParsedSource, template: cst.BaseExpression
                   ) -> Tuple[Optional[Tuple[cstutil.StringBuild, Optional[LocalAssignment]]], str]:
        """``((build, local), '')`` for a format string built from constant text and values (inline or the
        single-use local it names); ``(None, reason)`` when it is not."""
        local: Optional[LocalAssignment] = None
        expr = template
        if isinstance(template, cst.Name):
            try:
                local = resolve_single_use(parsed, template, self.id)
            except NoSafeFix as exc:
                return None, exc.reason
            expr = local.value
        try:
            build = cstutil.analyze_string_build(expr, parsed.imported_name)
        except cstutil.StringFormError as exc:
            return None, str(exc)
        has_text = any(p.kind == "lit" and p.text for p in build.parts)
        if build.kind == "literal" or not has_text or not build.expressions:
            return None, "the format string is not built from constant text and values"
        return (build, local), ""

    # -- escape-braces -----------------------------------------------------------------------
    def _apply_escape(self, match: Match, parsed: cstutil.ParsedSource,
                      decomposed: Tuple[cstutil.StringBuild, Optional[LocalAssignment]]) -> Edit:
        build, local = decomposed
        targets = self._escape_targets(parsed, build)
        if local is not None:
            match.node = local.statement          # the edit lands on the assignment, not on the format() call
        pairs = [(node, cstutil.call_node(cst.Name(ESCAPE_HELPER_NAME), [node])) for node in targets]
        module = cstutil.replace_nodes(parsed.module, pairs)
        try:
            module = insert_helper(module, ESCAPE_HELPER_SOURCE)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        notes = ["request data is brace-escaped by %s(): it is formatted as its own text and can no longer open "
                 "a format field" % ESCAPE_HELPER_NAME]
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    def _escape_targets(self, parsed: cstutil.ParsedSource, build: cstutil.StringBuild) -> List[cst.BaseExpression]:
        """The value expressions to wrap; refuses when a slot is not in plain format text."""
        skeleton = ""
        prefix = ""
        targets: List[cst.BaseExpression] = []
        parts = list(build.parts)
        for part in parts:
            if part.kind == "lit":
                prefix += part.text
                skeleton += part.text
                continue
            assert part.node is not None
            if part.pre_quoted:
                raise NoSafeFix("a shell-quoted operand in a format string is not understood", self.id)
            node = part.node
            if isinstance(node, cst.Name) and module_string_constant(parsed, node) is not None:
                const = module_string_constant(parsed, node) or ""
                prefix += const          # developer text: keep its braces meaningful
                skeleton += const
                continue
            state = format_state(prefix)
            if state != "text":
                raise NoSafeFix("the request value is placed inside a format field (%s): it is part of the "
                                "template's own syntax" % state, self.id)
            skeleton += "x"
            prefix += "x"
            if part.conversion == "int":
                continue                 # integers cannot contain braces
            targets.append(node)
        if not _valid_format(skeleton):
            raise NoSafeFix("the constant text is not a valid format string even for plain values", self.id)
        if not targets:
            raise NoSafeFix("no request value in the format string can contain braces: nothing to escape",
                            self.id)
        return targets

    # -- simple-fields -----------------------------------------------------------------------
    def _apply_simple_fields(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call,
                             template: cst.BaseExpression, method: str) -> Edit:
        if cstutil.comments_in(call):
            raise NoSafeFix("comments inside the format() call would be lost", self.id)
        self._check_template_evidence(parsed, template)
        replacement = self._safe_format_call(call, template, method)
        module = cstutil.replace_node(parsed.module, call, replacement)
        try:
            module = insert_helper(module, SAFE_FORMAT_SOURCE)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        notes = ["%s() accepts only plain fields ({}, {0}, {name}) with !s/!r/!a and a small literal spec: "
                 "attribute/index access such as {user.__class__} raises ValueError" % SAFE_FORMAT_NAME]
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    @staticmethod
    def _template_exprs(parsed: cstutil.ParsedSource, template: cst.BaseExpression) -> List[cst.CSTNode]:
        """``template`` plus every expression assigned to it when it is a local name."""
        exprs: List[cst.CSTNode] = [template]
        if isinstance(template, cst.Name):
            scope = parsed.scope_of(template)
            try:
                assigns = list(scope[template.value]) if scope is not None else []
            except Exception:
                assigns = []
            for a in assigns:
                target = parsed.parent_of(a.node) if isinstance(a.node, cst.CSTNode) else None
                assign = parsed.parent_of(target) if isinstance(target, cst.AssignTarget) else None
                if isinstance(assign, cst.Assign):
                    exprs.append(assign.value)
        return exprs

    def _check_template_evidence(self, parsed: cstutil.ParsedSource, template: cst.BaseExpression) -> None:
        """Refuse when the application's own templates need what the helper rejects."""
        for expr in self._template_exprs(parsed, template):
            for text in _string_literals(expr):
                why = _complex_fields(text)
                if why:
                    raise NoSafeFix("the application's own template %r uses %s, which cannot be preserved when "
                                    "the format string is request data" % (text[:40], why), self.id)

    def _safe_format_call(self, call: cst.Call, template: cst.BaseExpression, method: str) -> cst.Call:
        eq_none = cst.MaybeSentinel.DEFAULT
        if method == "format_map":
            if len(call.args) != 1 or call.args[0].keyword is not None or call.args[0].star:
                raise NoSafeFix("format_map() is not called with exactly one mapping argument", self.id)
            args_expr: cst.BaseExpression = cst.Tuple(elements=[], lpar=[cst.LeftParen()], rpar=[cst.RightParen()])
            mapping: cst.BaseExpression = call.args[0].value
        else:
            positional: List[cst.BaseElement] = []
            entries: List[cst.BaseDictElement] = []
            for arg in call.args:
                if arg.keyword is None and not arg.star:
                    positional.append(cst.Element(value=arg.value))
                elif arg.star == "*":
                    positional.append(cst.StarredElement(value=arg.value))
                elif arg.star == "**":
                    entries.append(cst.StarredDictElement(value=arg.value))
                else:
                    assert arg.keyword is not None
                    entries.append(cst.DictElement(key=cstutil.string_node(arg.keyword.value), value=arg.value))
            args_expr = self._tuple(positional)
            mapping = cst.Dict(elements=self._commas(entries))
        return cst.Call(func=cst.Name(SAFE_FORMAT_NAME), args=[
            cst.Arg(value=template, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
            cst.Arg(value=args_expr, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
            cst.Arg(value=mapping, comma=eq_none),
        ])

    @staticmethod
    def _commas(elements: List[Any]) -> List[Any]:
        out = []
        for i, el in enumerate(elements):
            comma = cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")) if i < len(elements) - 1 \
                else cst.MaybeSentinel.DEFAULT
            out.append(el.with_changes(comma=comma))
        return out

    def _tuple(self, elements: List[Any]) -> cst.Tuple:
        return cst.Tuple(elements=self._commas(elements), lpar=[cst.LeftParen()], rpar=[cst.RightParen()])

    # -- safe-substitute ---------------------------------------------------------------------
    def _apply_substitute(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call,
                          template: cst.BaseExpression, method: str,
                          decomposed: Optional[Tuple[cstutil.StringBuild, Optional[LocalAssignment]]]) -> Edit:
        if cstutil.comments_in(call):
            raise NoSafeFix("comments inside the format() call would be lost", self.id)
        for expr in self._template_exprs(parsed, template):
            for text in _string_literals(expr):
                if _has_plain_fields(text):
                    raise NoSafeFix("the template text %r uses {} fields, which string.Template does not "
                                    "understand ($name syntax)" % text[:40], self.id)
        if method == "format_map":
            if len(call.args) != 1 or call.args[0].keyword is not None or call.args[0].star:
                raise NoSafeFix("format_map() is not called with exactly one mapping argument", self.id)
            mapping: cst.BaseExpression = call.args[0].value
        else:
            if any(a.keyword is None and a.star != "**" for a in call.args):
                raise NoSafeFix("positional arguments cannot be substituted into a $-template", self.id)
            entries: List[cst.BaseDictElement] = []
            for arg in call.args:
                if arg.star == "**":
                    entries.append(cst.StarredDictElement(value=arg.value))
                else:
                    assert arg.keyword is not None
                    entries.append(cst.DictElement(key=cstutil.string_node(arg.keyword.value), value=arg.value))
            mapping = cst.Dict(elements=self._commas(entries))
        try:
            plan = cstutil.plan_module_import(parsed, "string", call)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        constructor = cstutil.call_node(cstutil.attribute_node(plan.local_name, "Template"), [template])
        new_call = cst.Call(func=cst.Attribute(value=constructor, attr=cst.Name("safe_substitute")),
                            args=[cst.Arg(value=mapping)])
        module = cstutil.replace_node(parsed.module, call, new_call)
        if plan.needs_insert:
            module = cstutil.add_module_import(module, "string")
        notes = ["string.Template(...).safe_substitute(): the placeholder syntax is $name/${name}; unknown names "
                 "are left in place"]
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    # -- str.replace second-order ------------------------------------------------------------
    def _apply_replace(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call) -> Edit:
        func = call.func
        assert isinstance(func, cst.Attribute)
        if cstutil.has_star_args(call) or any(a.keyword is not None for a in call.args) \
                or not 2 <= len(call.args) <= 3:
            raise NoSafeFix("str.replace is not called with plain positional (old, new[, count]) arguments", self.id)
        old_node, new_arg = call.args[0].value, call.args[1]
        old = cstutil.literal_value(old_node)
        if not old:
            raise NoSafeFix("the placeholder of str.replace is not a non-empty string literal", self.id)
        if cstutil.literal_value(new_arg.value) is not None:
            raise NoSafeFix("the replacement is a constant: nothing request-controlled to protect", self.id)
        base = func.value
        text = cstutil.literal_value(base)
        if text is None and isinstance(base, cst.Name):
            text = module_string_constant(parsed, base)
        if text is None:
            raise NoSafeFix("the template text is not a visible constant: the placeholder context cannot be "
                            "verified", self.id)
        if old not in text:
            raise NoSafeFix("the placeholder does not occur in the template text", self.id)
        start = 0
        while True:
            at = text.find(old, start)
            if at < 0:
                break
            state = format_state(text[:at])
            if state != "text":
                raise NoSafeFix("the placeholder sits inside a format field (%s)" % state, self.id)
            start = at + len(old)
        self._check_format_consumer(parsed, call)
        node = new_arg.value
        new = cstutil.call_node(cst.Name(ESCAPE_HELPER_NAME), [node])
        module = cstutil.replace_node(parsed.module, node, new)
        try:
            module = insert_helper(module, ESCAPE_HELPER_SOURCE)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        notes = ["the replacement is brace-escaped by %s(): when the result is formatted it appears as its own "
                 "text" % ESCAPE_HELPER_NAME]
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    def _check_format_consumer(self, parsed: cstutil.ParsedSource, call: cst.Call) -> None:
        """The replace result must be used as a ``str.format`` template and ONLY so."""
        attr = parsed.parent_of(call)
        if isinstance(attr, cst.Attribute) and attr.value is call:
            if attr.attr.value in FORMAT_METHODS and isinstance(parsed.parent_of(attr), cst.Call):
                return
            raise NoSafeFix("the str.replace result is used as .%s, not as a format string" % attr.attr.value,
                            self.id)
        assign = attr
        if not (isinstance(assign, cst.Assign) and len(assign.targets) == 1
                and isinstance(assign.targets[0].target, cst.Name)):
            raise NoSafeFix("the str.replace result does not flow into a format() call", self.id)
        name = assign.targets[0].target
        scope = parsed.scope_of(name)
        try:
            assigns = list(scope[name.value]) if scope is not None else []
        except Exception:
            assigns = []
        if len(assigns) != 1 or assigns[0].node is not name or not assigns[0].references:
            raise NoSafeFix("%r is reassigned or never used" % name.value, self.id)
        for ref in assigns[0].references:
            parent = parsed.parent_of(ref.node)
            if isinstance(parent, cst.Attribute) and parent.value is ref.node \
                    and parent.attr.value in FORMAT_METHODS and isinstance(parsed.parent_of(parent), cst.Call):
                continue
            arg = parent
            outer = parsed.parent_of(arg) if isinstance(arg, cst.Arg) else None
            if isinstance(outer, cst.Call) and parsed.imported_name(outer.func) in TEMPLATE_ENGINES:
                raise NoSafeFix("the replace result is rendered by a template engine: brace escaping does not "
                                "protect it (use fixed-template-with-context)", self.id)
            raise NoSafeFix("%r is used other than as a format string: escaping braces would change those "
                            "uses" % name.value, self.id)

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        return []


OPERATOR = SafeFormatOperator()
