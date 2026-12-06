"""Operator ``context-aware-escaping`` (family ``xss``).

Stops request data from being *marked safe* for HTML (or rendered with autoescape off)::

    mark_safe("<b>" + name + "</b>")            ->  format_html("<b>{}</b>", name)
    Markup(f"<p>{name}</p>")                    ->  Markup("<p>{}</p>").format(name)
    mark_safe(request.GET["q"])                 ->  conditional_escape(request.GET["q"])
    Markup(request.args["q"])                   ->  escape(request.args["q"])            (markupsafe)
    Environment(loader=l)                       ->  Environment(loader=l, autoescape=True)
    render_template_string("{{ x|safe }}", x=v) ->  render_template_string("{{ x }}", x=v)

How
    * ``mark_safe`` / ``SafeString`` -> Django ``format_html`` (constant HTML kept, every request value
      HTML-escaped and the result marked safe) or ``conditional_escape`` for a wholly request-controlled value.
      ``Markup`` -> ``Markup(template).format(values)`` (markupsafe escapes the format arguments) or
      ``markupsafe.escape``.  Both escapers are *conditional*: a value that is already safe (``escape()``,
      ``Markup``, ``format_html``...) is never escaped twice, and ``html.escape(x)`` operands are unwrapped so
      ``format_html`` escapes them exactly once.  Needed names are imported with an idempotent ``from ... import``
      (an existing import or alias is reused; a clash with another binding refuses).
    * The HTML is rebuilt from the string-build form (f-string, ``+``, ``%``, ``.format``): constant text is kept
      (its braces doubled), each request value becomes a ``{}`` field.  The build may be the call argument or a
      local name assigned once and used only by the sink (the assignment is rewritten and the sink call becomes
      the already-safe name).
    * ``Environment(...)`` / ``jinja2.Template(...)``: ``autoescape=True`` is set (``autoescape=False``/``None``
      replaced, a missing keyword added); ``render_template_string("...{{ v|safe }}...", v=...)``: the ``|safe``
      filter is dropped for context variables passed by the same call, so Flask's autoescape applies.

Parameters (typed, recipe-selectable)
    ``mode`` (``auto`` | ``format`` | ``escape``, default ``auto``): ``auto`` rebuilds a decomposable value with
    ``format_html``/``Markup.format`` and escapes a wholly request-controlled one; ``format`` requires a
    decomposable value; ``escape`` escapes the whole argument (constant HTML in it becomes visible text).

Refuses (:class:`NoSafeFix`)
    * a value that is not provably request data (not a request accessor, a traced tainted name, or a local
      assigned from one): escaping might destroy developer markup;
    * a value that already passes through an escaper (nothing to do) or a sanitiser that returns markup
      (``bleach.clean``, ``strip_tags``...): escaping again would double-encode;
    * a name that is a parameter, reassigned, or used elsewhere; an f-string with format specs/conversions;
      ``Markup(x, encoding=...)``; ``Environment(**opts)``, a non-literal ``autoescape``; an ``autoescape``
      that is already on.

Behavioural notes (also reported in ``Edit.notes``)
    HTML in request values is shown as text (``<`` -> ``&lt;``); with ``autoescape=True`` every ``{{ }}`` output
    of the environment is escaped, so trusted HTML variables need ``|safe``/``Markup``.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

import libcst as cst
from libcst.metadata import ImportAssignment

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.operators.template import (
    LocalAssignment,
    append_keywords,
    builtin_shadowed,
    module_string_constant,
    resolve_single_use,
    template_literal,
)
from pyspector.fix.registry import validate_params

OPERATOR_ID = "context-aware-escaping"

MARK_SAFE_NAMES = (
    "django.utils.safestring.mark_safe", "django.utils.html.mark_safe", "django.utils.safestring.SafeString",
    "django.utils.safestring.SafeText", "django.utils.encoding.mark_safe",
)
MARKUP_NAMES = (
    "markupsafe.Markup", "jinja2.Markup", "jinja2.utils.Markup", "flask.Markup", "flask.json.Markup",
    "jinja2.runtime.Markup",
)
ENVIRONMENT_NAMES = (
    "jinja2.Environment", "jinja2.environment.Environment", "jinja2.sandbox.SandboxedEnvironment",
    "jinja2.sandbox.ImmutableSandboxedEnvironment", "flask.templating.Environment", "jinja2.Template",
    "jinja2.environment.Template",
)
RENDER_STRING_NAMES = ("flask.render_template_string", "flask.templating.render_template_string")

#: Escapers that return an already-safe value (never escaped twice by format_html / Markup.format).
SAFE_ESCAPERS = (
    "django.utils.html.escape", "django.utils.html.conditional_escape", "markupsafe.escape",
    "markupsafe.escape_silent", "jinja2.escape", "flask.escape", "django.utils.safestring.mark_safe",
    "django.utils.html.format_html",
)
#: ``str``-returning escapers: unwrapped so the final escaper runs exactly once.
STR_ESCAPERS = ("html.escape", "cgi.escape")
#: Sanitisers that return intentional markup: escaping it again would double-encode.
SANITIZERS = (
    "bleach.clean", "bleach.linkify", "django.utils.html.strip_tags", "django.utils.html.urlize",
    "html_sanitizer.Sanitizer", "nh3.clean", "lxml.html.clean.clean_html",
)

DJANGO_HTML = "django.utils.html"


# ============================================================================================
# request-data predicate
# ============================================================================================

def tainted_names(descriptor: Any) -> Set[str]:
    """Names the finding itself says carry request data (trace assignments, tainted inputs, the source)."""
    names: Set[str] = set()
    for step in getattr(descriptor, "trace", None) or []:
        m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=(?!=)", step.expression or "")
        if m and step.kind in ("assign", "param", "call-arg", "field", "container"):
            names.add(m.group(1))
    for inp in getattr(descriptor, "required_inputs", None) or []:
        if inp.role == "tainted":
            names.add(inp.name)
    src = getattr(descriptor, "source", None)
    if src is not None and src.name:
        names.add(src.name)
    return names


def _segments(expr: cst.CSTNode) -> List[str]:
    """Names along an accessor chain from its root outward (``request.args.get(...)`` -> request, args, get).
    ``str(x)``/``int(x)``-style wrappers are looked through to their first argument."""
    out: List[str] = []
    cur: Optional[cst.CSTNode] = expr
    while cur is not None:
        if isinstance(cur, cst.Attribute):
            out.append(cur.attr.value)
            cur = cur.value
        elif isinstance(cur, cst.Subscript):
            cur = cur.value
        elif isinstance(cur, cst.Call):
            func = cur.func
            if isinstance(func, cst.Name) and func.value in ("str", "int", "float", "unicode") and cur.args:
                cur = cur.args[0].value
            else:
                cur = func
        elif isinstance(cur, cst.Name):
            out.append(cur.value)
            cur = None
        else:
            return []
    out.reverse()
    return out


def is_request_value(parsed: cstutil.ParsedSource, tainted: Set[str], expr: cst.BaseExpression,
                     depth: int = 0) -> bool:
    """True when ``expr`` is provably request data: a request accessor, a tainted/derived local name, a
    ``+``/``or`` combination of such values and literals."""
    if cstutil.literal_value(expr) is not None:
        return False
    if isinstance(expr, cst.BinaryOperation) and isinstance(expr.operator, cst.Add):
        # ``request_a + request_b`` is request data; ``"<b>" + request_a`` is developer markup around it
        return is_request_value(parsed, tainted, expr.left, depth) and is_request_value(
            parsed, tainted, expr.right, depth)
    if isinstance(expr, cst.BooleanOperation) and isinstance(expr.operator, cst.Or):
        sides = [expr.left, expr.right]
        return any(is_request_value(parsed, tainted, s, depth) for s in sides) and all(
            cstutil.literal_value(s) is not None or is_request_value(parsed, tainted, s, depth) for s in sides)
    if isinstance(expr, cst.Name):
        if expr.value in tainted:
            return True
        if depth >= 3:
            return False
        scope = parsed.scope_of(expr)
        try:
            assigns = list(scope[expr.value]) if scope is not None else []
        except Exception:
            return False
        if len(assigns) != 1 or not isinstance(assigns[0].node, cst.Name):
            return False
        target = parsed.parent_of(assigns[0].node)
        assign = parsed.parent_of(target) if isinstance(target, cst.AssignTarget) else None
        if not isinstance(assign, cst.Assign):
            return False
        return is_request_value(parsed, tainted, assign.value, depth + 1)
    segs = _segments(expr)
    if not segs:
        return False
    if "request" in segs[:2] or segs[0] in tainted:
        return True
    return False


# ============================================================================================
# imports
# ============================================================================================

def _from_imports(module: cst.Module, module_name: str, symbol: str) -> List[str]:
    """Local names bound by top-level ``from <module_name> import <symbol> [as x]`` statements."""
    found: List[str] = []
    for stmt in module.body:
        if not isinstance(stmt, cst.SimpleStatementLine):
            continue
        for small in stmt.body:
            if not isinstance(small, cst.ImportFrom) or small.relative or small.module is None:
                continue
            if cstutil.dotted_name(small.module) != module_name or isinstance(small.names, cst.ImportStar):
                continue
            for alias in small.names:
                if cstutil.dotted_name(alias.name) == symbol:
                    found.append(cstutil.dotted_name(alias.asname.name) if alias.asname  # type: ignore[arg-type]
                                 else symbol)
    return [f for f in found if f]


def plan_from_import(parsed: cstutil.ParsedSource, at: cst.CSTNode, module_name: str, symbol: str
                     ) -> Tuple[str, bool]:
    """``(local name, needs_insert)`` to use ``symbol`` of ``module_name`` at ``at``; :class:`NoSafeFix`-worthy
    clashes raise :class:`cstutil.ImportConflict`."""
    for local in _from_imports(parsed.module, module_name, symbol):
        assigns = cstutil._assignments_at(parsed, at, local)
        if assigns and all(isinstance(a, ImportAssignment) for a in assigns):
            return local, False
    if cstutil._assignments_at(parsed, at, symbol) or cstutil.module_binds(parsed.module, symbol):
        raise cstutil.ImportConflict("the name %r is already bound to something else at the use site" % symbol)
    return symbol, True


def add_from_import(module: cst.Module, module_name: str, symbol: str) -> cst.Module:
    """``from <module_name> import <symbol>`` after the leading import block (idempotent)."""
    if symbol in _from_imports(module, module_name, symbol):
        return module
    stmt = cst.parse_statement("from %s import %s\n" % (module_name, symbol))
    return cstutil._insert_statement(module, stmt, blank_before=0, blank_after=0)


# ============================================================================================
# the operator
# ============================================================================================

def _unsafe_marks(parsed: cstutil.ParsedSource) -> int:
    """Calls of mark_safe/Markup spellings whose argument is not a plain string literal."""
    count = 0
    for call, _ in parsed.calls():
        if parsed.imported_name(call.func) in MARK_SAFE_NAMES + MARKUP_NAMES:
            if not call.args or cstutil.literal_value(call.args[0].value) is None:
                count += 1
    return count


_URL_ATTRS = frozenset({
    "href", "src", "action", "formaction", "data", "srcdoc", "poster", "background", "cite", "longdesc", "usemap",
    "xlink:href", "manifest", "ping", "codebase", "icon", "profile", "srcset", "style", "is",
})
_WS = re.compile(r"\s*")


def html_hole_context(prefix: str) -> str:
    """Where a value interpolated right after the constant HTML ``prefix`` lands: ``text``, ``attr:<name>`` (inside
    a quoted attribute value), ``attr-unquoted``, ``tag-attr`` (tag/attribute-name position), ``script``,
    ``style`` or ``comment``.  A deliberately small tokenizer: anything it cannot place is not ``text``."""
    low = prefix.lower()
    n = len(prefix)
    i = 0
    raw_tag = None
    mode = "text"
    tag = ""
    closing = False
    while i < n:
        if mode == "text":
            if raw_tag:
                j = low.find("</" + raw_tag, i)
                if j < 0:
                    return raw_tag
                raw_tag = None
                i = j
                continue
            j = prefix.find("<", i)
            if j < 0:
                return "text"
            if prefix.startswith("<!--", j):
                k = prefix.find("-->", j + 4)
                if k < 0:
                    return "comment"
                i = k + 3
                continue
            m = re.match(r"</?([A-Za-z][A-Za-z0-9:-]*)", prefix[j:])
            if m is None:
                i = j + 1
                if i >= n:
                    return "tag-attr"
                continue
            tag, closing = m.group(1).lower(), prefix[j + 1] == "/"
            i = j + m.end()
            mode = "tag"
            if i >= n:
                return "tag-attr"
        else:
            i = _WS.match(prefix, i).end()
            while i < n and prefix[i] == "/":
                i += 1
                i = _WS.match(prefix, i).end()
            if i >= n:
                return "tag-attr"
            if prefix[i] == ">":
                mode = "text"
                i += 1
                if tag in ("script", "style") and not closing:
                    raw_tag = tag
                continue
            m = re.match(r"[^\s=/>]+", prefix[i:])
            if m is None:
                i += 1
                continue
            name = m.group(0).lower()
            i += m.end()
            i = _WS.match(prefix, i).end()
            if i >= n:
                return "tag-attr"
            if prefix[i] != "=":
                continue
            i += 1
            i = _WS.match(prefix, i).end()
            if i >= n:
                return "attr-unquoted"
            quote = prefix[i]
            if quote in "\"'":
                k = prefix.find(quote, i + 1)
                if k < 0:
                    return "attr:" + name
                i = k + 1
                continue
            m2 = re.match(r"[^\s>]*", prefix[i:])
            i += m2.end()
            if i >= n:
                return "attr-unquoted"
    return "tag-attr" if mode == "tag" else (raw_tag or "text")


def escaping_suffices(context: str) -> bool:
    """HTML entity escaping is a complete defence only in element text and in quoted attributes that are
    neither event handlers, URLs nor CSS."""
    if context == "text":
        return True
    if context.startswith("attr:"):
        name = context[5:]
        return not (name.startswith("on") or name in _URL_ATTRS)
    return False


class ContextAwareEscapingOperator(FixOperator):
    id = OPERATOR_ID
    families = ("xss",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "mode": {
                "type": "string",
                "enum": ["auto", "format", "escape"],
                "default": "auto",
                "description": "format = rebuild the HTML with format_html/Markup.format; escape = escape the "
                               "whole value; auto = format when the value is built from constant HTML",
            },
        },
        "additionalProperties": False,
    }
    priority = 10

    def describe(self) -> str:
        return ("Escape request data instead of marking it safe (format_html / Markup.format / "
                "conditional_escape / escape), enforce autoescape on Jinja2 environments and drop |safe on "
                "request values")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            return self._kind(parsed, call) is not None

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        kind = self._kind(parsed, call) or ""
        if kind in ("mark-safe", "markup"):
            arg = self._single_argument(call, kind)
            self._check_descriptor_argument(ctx, arg)
        return Match(operator=self.id, file=ctx.file, node=call,
                     description="%s of request data" % kind,
                     info={"parsed": parsed, "call": call, "kind": kind, "descriptor": ctx.descriptor})

    def _kind(self, parsed: cstutil.ParsedSource, call: cst.Call) -> Optional[str]:
        name = parsed.imported_name(call.func)
        if name in MARK_SAFE_NAMES:
            return "mark-safe"
        if name in MARKUP_NAMES:
            return "markup"
        if name in ENVIRONMENT_NAMES:
            return "environment"
        if name in RENDER_STRING_NAMES:
            return "render-string"
        return None

    def _single_argument(self, call: cst.Call, kind: str) -> cst.Arg:
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs", self.id)
        if len(call.args) != 1 or call.args[0].keyword is not None:
            raise NoSafeFix("%s is called with more than one argument (encoding/errors/keywords)" % kind, self.id)
        return call.args[0]

    def _check_descriptor_argument(self, ctx: MatchContext, arg: cst.Arg) -> None:
        info = ctx.descriptor.sink.argument
        if info.receiver:
            raise NoSafeFix("the dangerous part is the call receiver, not the marked value", self.id)
        if info.index is not None and info.index != 0:
            raise NoSafeFix("the dangerous argument (index %d) is not the marked value" % info.index, self.id)
        span = ctx.argument_span()
        if span is not None:
            arg_span = ctx.parsed.span(arg.value)
            if not arg_span.overlaps(span) and arg_span != span:
                raise NoSafeFix("the dangerous argument is not the marked expression", self.id)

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
        kind: str = info["kind"]
        call: cst.Call = info["call"]
        if kind == "environment":
            return self._apply_environment(match, parsed, call)
        if kind == "render-string":
            return self._apply_render_string(match, parsed, call)
        return self._apply_mark(match, parsed, call, kind, str(params["mode"]), info["descriptor"])

    # -- mark_safe / Markup ------------------------------------------------------------------
    def _apply_mark(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call, kind: str, mode: str,
                    descriptor: Any) -> Edit:
        arg = self._single_argument(call, kind)
        value = arg.value
        tainted = tainted_names(descriptor)
        local: Optional[LocalAssignment] = None
        expr: cst.BaseExpression = value
        if isinstance(value, cst.Name):
            try:
                local = resolve_single_use(parsed, value, self.id)
                expr = local.value
            except NoSafeFix:
                local = None
        build = self._build(parsed, expr)
        if build is None and local is not None:
            local, expr = None, value              # a plain value read: escape at the sink, keep the assignment
        if mode == "format" and build is None:
            raise NoSafeFix("the marked value is not built from constant HTML and values: nothing to format",
                            self.id)
        if mode == "auto" and build is None and isinstance(value, cst.Name) and local is None \
                and not is_request_value(parsed, tainted, value):
            raise NoSafeFix("%r is not provably request data (a parameter or reassigned name): escaping it "
                            "could destroy developer markup" % value.value, self.id)
        if build is not None and mode != "escape":
            return self._apply_format(match, parsed, call, kind, arg, local, build, tainted)
        return self._apply_escape(match, parsed, call, kind, value, tainted, explicit=mode == "escape")

    def _build(self, parsed: cstutil.ParsedSource, expr: cst.BaseExpression) -> Optional[cstutil.StringBuild]:
        try:
            build = cstutil.analyze_string_build(expr, parsed.imported_name)
        except cstutil.NotStringBuild:
            return None
        except cstutil.StringFormError as exc:
            raise NoSafeFix("the marked HTML cannot be decomposed safely: %s" % exc, self.id)
        if build.kind == "literal" or not build.expressions \
                or not any(p.kind == "lit" and p.text for p in build.parts):
            return None
        return build

    def _classify_value(self, parsed: cstutil.ParsedSource, tainted: Set[str], node: cst.BaseExpression
                        ) -> Tuple[str, cst.BaseExpression]:
        """``(kind, expression to pass)``: kind is ``raw`` | ``safe`` | ``const``."""
        if isinstance(node, cst.Call):
            name = parsed.imported_name(node.func)
            if name in SANITIZERS:
                raise NoSafeFix("a value passes through %s, which returns markup: escaping it again would "
                                "double-encode" % name, self.id)
            if name in SAFE_ESCAPERS:
                return "safe", node
            if name in STR_ESCAPERS:
                if len(node.args) != 1 or node.args[0].keyword is not None or node.args[0].star:
                    raise NoSafeFix("%s with options cannot be unwrapped" % name, self.id)
                return "raw", node.args[0].value
        if isinstance(node, cst.Name) and module_string_constant(parsed, node) is not None:
            return "const", node
        if is_request_value(parsed, tainted, node):
            return "raw", node
        raise NoSafeFix("the interpolated value %r is not provably request data: escaping it might destroy "
                        "developer markup" % parsed.code_for(node)[:40], self.id)

    def _apply_format(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call, kind: str, arg: cst.Arg,
                      local: Optional[LocalAssignment], build: cstutil.StringBuild, tainted: Set[str]) -> Edit:
        if cstutil.comments_in(call):
            raise NoSafeFix("comments inside the marked call would be lost", self.id)
        if any(p.conversion == "int" for p in build.expressions) and builtin_shadowed(parsed, call, "int"):
            raise NoSafeFix("the builtin 'int' is shadowed at the call site", self.id)
        text = ""
        html_prefix = ""
        values: List[cst.BaseExpression] = []
        raw = 0
        for part in build.parts:
            if part.kind == "lit":
                text += part.text.replace("{", "{{").replace("}", "}}")
                html_prefix += part.text
                continue
            assert part.node is not None
            if part.pre_quoted:
                raise NoSafeFix("a shell-quoted operand in HTML is not understood", self.id)
            vkind, node = self._classify_value(parsed, tainted, part.node)
            if vkind == "const":
                const_text = module_string_constant(parsed, part.node) or ""
                text += const_text.replace("{", "{{").replace("}", "}}")
                html_prefix += const_text
                continue
            if vkind == "raw":
                context = html_hole_context(html_prefix)
                if not escaping_suffices(context):
                    raise NoSafeFix("the request value lands in an HTML %s context where entity escaping is not "
                                    "enough (event handler, URL, CSS, script or unquoted/tag position): the "
                                    "injection would stay exploitable" % context, self.id)
                raw += 1
            html_prefix += "X"
            if part.conversion == "int":
                node = cstutil.call_node(cst.Name("int"), [node])
            text += "{}"
            values.append(node)
        if raw == 0:
            raise NoSafeFix("every interpolated value is already escaped: nothing to do", self.id)
        template = template_literal(text, build.quote, parsed.encoding)
        value_args = [cst.Arg(value=v, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
                      for v in values]
        value_args[-1] = value_args[-1].with_changes(comma=cst.MaybeSentinel.DEFAULT)
        import_plan: Optional[Tuple[str, bool]] = None
        if kind == "mark-safe":
            try:
                import_plan = plan_from_import(parsed, call, DJANGO_HTML, "format_html")
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
            new_expr: cst.BaseExpression = cst.Call(
                func=cst.Name(import_plan[0]),
                args=[cst.Arg(value=template, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))]
                + value_args)
            note = "format_html() escapes every value and marks the result safe"
        else:
            new_expr = cst.Call(
                func=cst.Attribute(value=cst.Call(func=call.func, args=[cst.Arg(value=template)]),
                                   attr=cst.Name("format")),
                args=value_args)
            note = "Markup.format() escapes every value and keeps the result a Markup"
        if local is not None:
            pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = [(local.value, new_expr), (call, arg.value)]
        else:
            pairs = [(call, new_expr)]
        module = cstutil.replace_nodes(parsed.module, pairs)
        if import_plan is not None and import_plan[1]:
            module = add_from_import(module, DJANGO_HTML, "format_html")
        notes = [note, "HTML in request values is now shown as text"]
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    @staticmethod
    def _contains_request_value(parsed: cstutil.ParsedSource, tainted: Set[str], expr: cst.BaseExpression) -> bool:
        found: List[bool] = []

        class _V(cst.CSTVisitor):
            def on_visit(self, node: cst.CSTNode) -> bool:
                if isinstance(node, cst.BaseExpression) and is_request_value(parsed, tainted, node):
                    found.append(True)
                    return False
                return True

        expr.visit(_V())
        return bool(found)

    def _apply_escape(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call, kind: str,
                      value: cst.BaseExpression, tainted: Set[str], explicit: bool = False) -> Edit:
        if isinstance(value, cst.Call):
            name = parsed.imported_name(value.func)
            if name in SAFE_ESCAPERS:
                raise NoSafeFix("the value already passes through %s: escaping it again would double-encode"
                                % name, self.id)
            if name in SANITIZERS:
                raise NoSafeFix("the value passes through %s, which returns markup: escaping it again would "
                                "double-encode" % name, self.id)
            if name in STR_ESCAPERS:
                raise NoSafeFix("the value already passes through %s" % name, self.id)
        proven = is_request_value(parsed, tainted, value) or (
            explicit and self._contains_request_value(parsed, tainted, value))
        if not proven:
            raise NoSafeFix("the marked value %r is not provably request data: escaping it might destroy "
                            "developer markup" % parsed.code_for(value)[:40], self.id)
        module_name, symbol = (DJANGO_HTML, "conditional_escape") if kind == "mark-safe" else ("markupsafe", "escape")
        try:
            local_name, needs = plan_from_import(parsed, call, module_name, symbol)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        new_call = call.with_changes(func=cst.Name(local_name))
        module = cstutil.replace_node(parsed.module, call, new_call)
        if needs:
            module = add_from_import(module, module_name, symbol)
        notes = ["%s() escapes the value unless it is already safe (no double escaping)" % symbol,
                 "HTML in the request value is now shown as text"]
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    # -- autoescape enforcement --------------------------------------------------------------
    def _apply_environment(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call) -> Edit:
        if cstutil.has_star_args(call):
            raise NoSafeFix("the environment is built with *args/**kwargs: autoescape cannot be inspected", self.id)
        kws = cstutil.keyword_args(call)
        existing = kws.get("autoescape")
        notes = ["templates rendered by this environment now HTML-escape {{ }} output; trusted HTML values need "
                 "|safe or Markup"]
        if existing is None:
            new_call = append_keywords(call, [("autoescape", cst.Name("True"))])
            module = cstutil.replace_node(parsed.module, call, new_call)
            return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)
        pos, arg = existing
        value = arg.value
        if isinstance(value, cst.Name) and value.value == "True":
            raise NoSafeFix("autoescape is already enabled", self.id)
        if isinstance(value, cst.Call) and parsed.imported_name(value.func) in (
                "jinja2.select_autoescape", "jinja2.utils.select_autoescape"):
            raise NoSafeFix("autoescape is already driven by select_autoescape()", self.id)
        off = (isinstance(value, cst.Name) and value.value in ("False", "None")) or (
            isinstance(value, cst.Integer) and value.evaluated_value == 0)
        if not off:
            raise NoSafeFix("autoescape is not a literal: it cannot be judged", self.id)
        module = cstutil.replace_node(parsed.module, value, cst.Name("True"))
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    _SAFE_FILTER = re.compile(r"\{\{(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*)\|\s*safe(\s*)\}\}")

    def _apply_render_string(self, match: Match, parsed: cstutil.ParsedSource, call: cst.Call) -> Edit:
        if cstutil.has_star_args(call) or not call.args or call.args[0].keyword is not None:
            raise NoSafeFix("the render_template_string call is not (literal_template, **context)", self.id)
        template_node = call.args[0].value
        text = cstutil.literal_value(template_node)
        if text is None or not isinstance(template_node, cst.SimpleString):
            raise NoSafeFix("the template is not a plain string literal: use fixed-template-with-context for "
                            "templates built from request data", self.id)
        context = {a.keyword.value for a in call.args[1:] if a.keyword is not None
                   and cstutil.literal_value(a.value) is None}
        hits = [m for m in self._SAFE_FILTER.finditer(text) if m.group(2) in context]
        if not hits:
            raise NoSafeFix("no request-controlled context variable is rendered with |safe: autoescape already "
                            "applies", self.id)
        new_text = self._SAFE_FILTER.sub(
            lambda m: ("{{%s%s%s}}" % (m.group(1), m.group(2), m.group(4)))
            if m.group(2) in context else m.group(0), text)
        quote = cstutil._quote_of(template_node) or '"'
        new_node = template_literal(new_text, quote, parsed.encoding)
        module = cstutil.replace_node(parsed.module, template_node, new_node)
        notes = ["|safe removed for %s: Flask's autoescape now encodes HTML in those values"
                 % ", ".join(sorted({m.group(2) for m in hits}))]
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        before = _unsafe_marks(ctx.parsed)
        after = _unsafe_marks(new_parsed)
        if before and after >= before:
            return ["the number of mark_safe/Markup calls on non-literal values did not decrease (%d -> %d)"
                    % (before, after)]
        return []


OPERATOR = ContextAwareEscapingOperator()
