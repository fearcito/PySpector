"""Operator ``fixed-template-with-context`` (family ``ssti``).

Turns a template whose *source text* is built from request data into a CONSTANT template that receives the
same data as explicit context variables::

    render_template_string("<h1>Hello " + name + "</h1>", motd=m)
        ->  render_template_string("<h1>Hello {{ name }}</h1>", name=name, motd=m)
    jinja2.Template(f"<p>{user}</p>").render()           ->  jinja2.Template("<p>{{ user }}</p>").render(user=user)
    Environment().from_string("a " + x).render(k=1)      ->  Environment().from_string("a {{ x }}").render(x=x, k=1)
    django.template.Template("<p>" + x + "</p>").render(Context({}))
                                                         ->  Template("<p>{{ x }}</p>").render(Context({"x": x}))

How
    The template expression is decomposed with :func:`pyspector.fix.cstutil.analyze_string_build` (f-string,
    ``+``, ``%``, ``.format``, implicit concatenation).  Constant text stays; every interpolated value
    becomes ``{{ key }}`` (or ``{{ key|safe }}`` with ``escape=False``) and is passed as a context variable of
    the same render call.  The template may be the call argument itself or a local name assigned exactly once,
    in the same straight-line block, and used only by the sink (the assignment is rewritten then).  The new
    template is parsed with Jinja2 when available to prove it is well formed; the slot must sit in plain
    template TEXT (not inside ``{{ }}``/``{% %}``/``{# #}``/``raw``), because a value used as template *code*
    cannot become data.  Interpolations that are plain module-level string constants are not request data and
    stay inside the template text.

Parameters (typed, recipe-selectable)
    ``escape`` (bool, default ``True``): values are rendered through the engine's normal ``{{ key }}`` output
    (Flask/Django autoescape applies, ``jinja2.Template`` stays raw).  ``False`` renders ``{{ key|safe }}``,
    which reproduces the original "inserted verbatim" output byte for byte, *including* HTML in the value.

Refuses (:class:`NoSafeFix`)
    * the template text is entirely request data (nothing constant to keep: the contract is unknowable);
    * the value is placed inside template code (``{{ ... }}``, ``{% ... %}``, a comment, ``raw``) or against a
      brace (``{`` + value would form ``{{{``);
    * the template is not statically reconstructible (a parameter, an attribute, a call result), the local
      name is reassigned/used elsewhere/not in the same block, or an interpolated expression has side effects;
    * the render call cannot take extra context (``**ctx``, ``*args``, a ``Template`` object stored in a
      variable, a Django context that is not a dict literal / empty ``Context()``);
    * an interpolation uses an f-string format spec/conversion or is not a simple value;
    * the template engine is not Flask/Jinja2/Django (Mako, Tornado, ``string.Template`` ...).

Behavioural notes (also reported in ``Edit.notes``)
    * The value is no longer part of the template *source*; template syntax in it is rendered as text.
    * With autoescape (Flask, Django) the value is HTML-escaped unless ``escape=False``.

Shared helpers
    The "local single-use assignment", purity and string-constant helpers at the top of this module are also
    used by the sibling operators (``eval_safe``, ``format_values``, ``escape``).
"""
from __future__ import annotations

import keyword
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "fixed-template-with-context"

FLASK_SINKS = ("flask.render_template_string", "flask.templating.render_template_string")
JINJA_TEMPLATES = ("jinja2.Template", "jinja2.environment.Template")
JINJA_ENVIRONMENTS = (
    "jinja2.Environment", "jinja2.environment.Environment", "jinja2.sandbox.SandboxedEnvironment",
    "jinja2.sandbox.ImmutableSandboxedEnvironment", "flask.templating.Environment",
)
DJANGO_TEMPLATES = ("django.template.Template", "django.template.base.Template")
DJANGO_CONTEXTS = ("django.template.Context", "django.template.context.Context")


# ============================================================================================
# shared helpers (also imported by eval_safe / format_values / escape)
# ============================================================================================

_PURE_METHODS = frozenset({
    "get", "getlist", "get_json", "get_data", "strip", "lstrip", "rstrip", "lower", "upper", "title",
    "capitalize", "casefold",
})
_PURE_BUILTINS = frozenset({"str", "int", "float", "len"})


def is_pure(expr: cst.BaseExpression, parsed: Optional[cstutil.ParsedSource] = None) -> bool:
    """True when evaluating ``expr`` twice/later cannot change anything: literals, names, attribute chains,
    literal subscripts, ``str()/int()/float()/len()`` of pure values and the read-only accessor methods
    (``request.args.get("x")``, ``name.strip()``...) on pure receivers."""
    if isinstance(expr, (cst.Name, cst.Integer, cst.Float, cst.SimpleString)):
        return True
    if isinstance(expr, cst.Attribute):
        return is_pure(expr.value, parsed)
    if isinstance(expr, cst.Subscript):
        if not is_pure(expr.value, parsed):
            return False
        for el in expr.slice:
            if not isinstance(el, cst.SubscriptElement) or not isinstance(el.slice, cst.Index):
                return False
            if el.slice.star is not None or not is_pure(el.slice.value, parsed):
                return False
        return True
    if isinstance(expr, cst.Call):
        if any(a.star for a in expr.args) or not all(is_pure(a.value, parsed) for a in expr.args):
            return False
        func = expr.func
        if isinstance(func, cst.Name):
            return func.value in _PURE_BUILTINS and (parsed is None or parsed.is_builtin(func))
        if isinstance(func, cst.Attribute):
            return func.attr.value in _PURE_METHODS and is_pure(func.value, parsed)
    return False


def names_read(expr: cst.CSTNode) -> Set[str]:
    """Every identifier read anywhere inside ``expr`` (attribute names excluded)."""
    found: Set[str] = set()

    class _V(cst.CSTVisitor):
        def visit_Name(self, node: cst.Name) -> None:
            found.add(node.value)

        def visit_Attribute(self, node: cst.Attribute) -> bool:
            node.value.visit(self)
            return False

        def visit_Arg(self, node: cst.Arg) -> bool:
            node.value.visit(self)        # skip the keyword name
            return False

    expr.visit(_V())
    return found


@dataclass
class LocalAssignment:
    """A local name assigned exactly once (``name = <value>``) and used only at the sink."""

    name: cst.Name                       # the use (the sink argument)
    assign: cst.Assign
    statement: cst.SimpleStatementLine
    value: cst.BaseExpression
    between: List[cst.CSTNode]           # statements between the assignment and the sink statement

    def check_moved(self, moved: Sequence[cst.BaseExpression], op_id: str) -> None:
        """Refuse when a ``moved`` expression (evaluation moves from the assignment to the sink statement)
        reads a name that a statement in between rebinds."""
        read: Set[str] = set()
        for expr in moved:
            read |= names_read(expr)
        for between in self.between:
            for small in between.body:  # type: ignore[attr-defined]
                for t in small.targets:
                    if t.target.value in read:
                        raise NoSafeFix("a value used by %r is reassigned before the sink" % self.name.value, op_id)


def module_string_constant(parsed: cstutil.ParsedSource, name: cst.Name) -> Optional[str]:
    """The value of a module-level ``NAME = "literal"`` the name resolves to (single assignment), else ``None``."""
    scope = parsed.scope_of(name)
    if scope is None:
        return None
    try:
        assigns = list(scope[name.value])
    except Exception:
        return None
    if len(assigns) != 1 or not isinstance(assigns[0].node, cst.Name):
        return None
    target = parsed.parent_of(assigns[0].node)
    assign = parsed.parent_of(target) if isinstance(target, cst.AssignTarget) else None
    if not isinstance(assign, cst.Assign) or len(assign.targets) != 1:
        return None
    line = parsed.parent_of(assign)
    if not isinstance(line, cst.SimpleStatementLine) or not isinstance(parsed.parent_of(line), cst.Module):
        return None
    return cstutil.literal_value(assign.value)


def builtin_shadowed(parsed: cstutil.ParsedSource, at: cst.CSTNode, name: str) -> bool:
    """True when ``name`` is rebound (anything but the builtin) in the scope of ``at``."""
    from libcst.metadata import BuiltinAssignment

    return any(not isinstance(a, BuiltinAssignment) for a in cstutil._assignments_at(parsed, at, name))


def resolve_single_use(parsed: cstutil.ParsedSource, name: cst.Name, op_id: str) -> LocalAssignment:
    """The single straight-line assignment that defines the local ``name`` used at a sink.

    Raises :class:`NoSafeFix` unless: exactly one assignment ``name = <expr>`` exists; the name is read only
    by the sink; the assignment and the statement holding the sink are simple statements of the SAME block
    with the assignment first; every statement in between is a plain assignment to plain names.  Callers
    that move expressions from the assignment to the sink statement must also call
    :meth:`LocalAssignment.check_moved`.
    """
    scope = parsed.scope_of(name)
    assigns: List[Any] = []
    if scope is not None:
        try:
            assigns = list(scope[name.value])
        except Exception:
            assigns = []
    if len(assigns) != 1 or not isinstance(assigns[0].node, cst.Name):
        raise NoSafeFix("%r is not a local name assigned exactly once" % name.value, op_id)
    assignment = assigns[0]
    if len(assignment.references) != 1:
        raise NoSafeFix("%r is used in more than one place" % name.value, op_id)
    target = parsed.parent_of(assignment.node)
    assign = parsed.parent_of(target) if isinstance(target, cst.AssignTarget) else None
    if not isinstance(assign, cst.Assign) or len(assign.targets) != 1:
        raise NoSafeFix("%r is not defined by a plain assignment" % name.value, op_id)
    statement = parsed.parent_of(assign)
    if not isinstance(statement, cst.SimpleStatementLine) or len(statement.body) != 1:
        raise NoSafeFix("the assignment of %r shares a line with other statements" % name.value, op_id)
    suite = parsed.parent_of(statement)
    if not isinstance(suite, (cst.IndentedBlock, cst.Module)):
        raise NoSafeFix("the assignment of %r is not in a plain block" % name.value, op_id)
    body = list(suite.body)
    first = next((i for i, s in enumerate(body) if s is statement), -1)
    node: Optional[cst.CSTNode] = name
    use_stmt: Optional[cst.CSTNode] = None
    while node is not None:
        parent = parsed.parent_of(node)
        if parent is suite:
            use_stmt = node
            break
        node = parent
    last = next((i for i, s in enumerate(body) if s is use_stmt), -1)
    if first < 0 or last <= first:
        raise NoSafeFix("the sink is not in the same block as the assignment of %r" % name.value, op_id)
    if not isinstance(use_stmt, cst.SimpleStatementLine):
        raise NoSafeFix("the sink statement is a compound statement", op_id)
    between = body[first + 1:last]
    for stmt in between:
        ok = isinstance(stmt, cst.SimpleStatementLine) and all(
            isinstance(s, cst.Assign) and all(isinstance(t.target, cst.Name) for t in s.targets)
            for s in stmt.body)
        if not ok:
            raise NoSafeFix("statements between the assignment of %r and its use are not plain assignments"
                            % name.value, op_id)
    return LocalAssignment(name=name, assign=assign, statement=statement, value=assign.value, between=between)


def insert_helper(module: cst.Module, source: str) -> cst.Module:
    """:func:`cstutil.add_module_function`, but a helper that lands at the very top of a file (no imports/
    docstring before it) does not start the file with blank lines.  Idempotent; raises
    :class:`cstutil.ImportConflict` for a clashing name."""
    out = cstutil.add_module_function(module, source)
    if out is module or not out.body:
        return out
    first = out.body[0]
    if isinstance(first, cst.FunctionDef) and first.name.value == cst.parse_statement(source.rstrip("\n") + "\n").name.value \
            and first.leading_lines and all(line.comment is None for line in first.leading_lines):
        out = out.with_changes(body=[first.with_changes(leading_lines=[])] + list(out.body[1:]))
    return out


def template_literal(text: str, quote: str, encoding: str) -> cst.SimpleString:
    """A string literal for ``text``: triple-quoted when it spans lines (readable templates), else a plain
    literal in the original quote style."""
    if "\n" in text and "\r" not in text and '"""' not in text and not text.endswith('"') \
            and all(ch == "\n" or (ord(ch) >= 32 and ord(ch) != 127 and ch.isprintable()
                                   and cstutil._encodable(ch, encoding)) for ch in text):
        return cst.SimpleString('"""' + text.replace("\\", "\\\\") + '"""')
    return cstutil.string_node(text, quote if quote in ("'", '"') else '"', encoding)


def _separator(call: cst.Call) -> cst.Comma:
    """The comma (and the whitespace after it) that separates two arguments of ``call`` in its own style."""
    args = list(call.args)
    for arg in args[:-1]:
        if isinstance(arg.comma, cst.Comma):
            return arg.comma
    if isinstance(call.whitespace_before_args, cst.ParenthesizedWhitespace):
        return cst.Comma(whitespace_after=call.whitespace_before_args)
    return cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))


def append_keywords(call: cst.Call, items: Sequence[Tuple[str, cst.BaseExpression]]) -> cst.Call:
    """``call`` with ``name=value`` arguments appended, keeping the call's layout (single line, multi-line,
    trailing comma)."""
    if not items:
        return call
    args = list(call.args)
    eq = cst.AssignEqual(whitespace_before=cst.SimpleWhitespace(""), whitespace_after=cst.SimpleWhitespace(""))
    new = [cst.Arg(keyword=cst.Name(k), equal=eq, value=v) for k, v in items]
    if not args:
        for i in range(len(new) - 1):
            new[i] = new[i].with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
        return call.with_changes(args=new)
    last = args[-1]
    sep = _separator(call)
    for i in range(len(new) - 1):
        new[i] = new[i].with_changes(comma=sep, whitespace_after_arg=last.whitespace_after_arg
                                     if isinstance(last.comma, cst.Comma) else cst.SimpleWhitespace(""))
    if isinstance(last.comma, cst.Comma):
        # trailing-comma style: the old last argument becomes an inner one, the new last one keeps the trailer
        args[-1] = last.with_changes(comma=sep)
        new[-1] = new[-1].with_changes(comma=last.comma, whitespace_after_arg=last.whitespace_after_arg)
    else:
        # no trailing comma: the old last argument hands its closing whitespace to the new last one
        args[-1] = last.with_changes(comma=sep, whitespace_after_arg=cst.SimpleWhitespace(""))
        new[-1] = new[-1].with_changes(whitespace_after_arg=last.whitespace_after_arg)
    return call.with_changes(args=args + new)


# ============================================================================================
# template text analysis
# ============================================================================================

_DELIMS = re.compile(r"\{\{|\}\}|\{%|%\}|\{#|#\}")
_CODE_SPANS = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.S)
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RAW = re.compile(r"\{%-?\s*raw\b|\{%-?\s*verbatim\b")

#: Names a context key must never take (engine globals / render-call parameters).
RESERVED_KEYS = frozenset({
    "request", "session", "g", "config", "url_for", "get_flashed_messages", "self", "loop", "range", "dict",
    "lipsum", "cycler", "joiner", "namespace", "true", "false", "none", "template_source", "source", "context",
    "kwargs", "args", "csrf_token", "perms", "user", "forloop", "block", "super",
})


def text_state(prefix: str) -> str:
    """``'text'`` | ``'expr'`` | ``'stmt'`` | ``'comment'``: the template state at the end of ``prefix``."""
    state = "text"
    for m in _DELIMS.finditer(prefix):
        tok = m.group(0)
        if state == "text":
            state = {"{{": "expr", "{%": "stmt", "{#": "comment"}.get(tok, "text")
        elif state == "expr" and tok == "}}":
            state = "text"
        elif state == "stmt" and tok == "%}":
            state = "text"
        elif state == "comment" and tok == "#}":
            state = "text"
    return state


def _jinja_parse_error(template: str) -> Optional[str]:
    try:
        import jinja2
    except ImportError:  # pragma: no cover - jinja2 is a PySpector dependency
        return None
    try:
        jinja2.Environment().parse(template)
    except jinja2.TemplateSyntaxError as exc:
        return str(exc)
    except Exception as exc:  # pragma: no cover
        return "%s: %s" % (type(exc).__name__, exc)
    return None


def _is_simple_name(text: str) -> bool:
    return bool(re.match(r"^[A-Za-z][A-Za-z0-9_]*$", text)) and not keyword.iskeyword(text)


# ============================================================================================
# the operator
# ============================================================================================

class FixedTemplateOperator(FixOperator):
    id = OPERATOR_ID
    families = ("ssti",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "escape": {
                "type": "boolean",
                "default": True,
                "description": "render values through the engine's escaping output (False: {{ key|safe }}, "
                               "which keeps the original raw insertion)",
            },
        },
        "additionalProperties": False,
    }
    priority = 20

    def describe(self) -> str:
        return ("Render a constant template and pass request values as explicit context variables "
                "(render_template_string / jinja2.Template / Environment.from_string / django Template)")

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
        arg = self._template_argument(call, kind)
        self._check_descriptor_argument(ctx, call, arg[1])
        render_call = self._render_call(parsed, call, kind)
        if kind == "flask":
            if cstutil.has_star_args(call):
                raise NoSafeFix("the call uses *args/**kwargs: context keys cannot be kept collision free", self.id)
            target_call = call
        else:
            target_call = render_call
            if any(a.star for a in render_call.args):
                raise NoSafeFix("render() receives **kwargs/*args: context keys cannot be kept collision free",
                                self.id)
        return Match(
            operator=self.id,
            file=ctx.file,
            node=call,
            description="%s template built from request data -> constant template + context" % kind,
            info={"parsed": parsed, "kind": kind, "call": call, "arg": arg, "render_call": render_call,
                  "target_call": target_call, "encoding": parsed.encoding},
        )

    # -- sink classification -----------------------------------------------------------------
    def _kind(self, parsed: cstutil.ParsedSource, call: cst.Call) -> Optional[str]:
        name = parsed.imported_name(call.func)
        if name in FLASK_SINKS:
            return "flask"
        if name in JINJA_TEMPLATES:
            return "jinja"
        if name in DJANGO_TEMPLATES:
            return "django"
        if isinstance(call.func, cst.Attribute) and call.func.attr.value == "from_string":
            return "from-string"
        return None

    def _template_argument(self, call: cst.Call, kind: str) -> Tuple[int, cst.Arg]:
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: the template argument cannot be determined", self.id)
        positional = cstutil.positional_args(call)
        kws = cstutil.keyword_args(call)
        keyword_name = {"flask": "source", "jinja": "source", "django": "template_string",
                        "from-string": "source"}[kind]
        if positional and keyword_name in kws:
            raise NoSafeFix("the template is passed twice", self.id)
        found = cstutil.get_arg(call, 0, None) if positional else kws.get(keyword_name)
        if found is None:
            raise NoSafeFix("the call has no template argument", self.id)
        return found[0], found[1]

    def _check_descriptor_argument(self, ctx: MatchContext, call: cst.Call, arg: cst.Arg) -> None:
        info = ctx.descriptor.sink.argument
        if info.receiver:
            raise NoSafeFix("the dangerous part is the call receiver, not the template", self.id)
        if info.index is not None and info.index != 0 and arg.keyword is None:
            raise NoSafeFix("the dangerous argument (index %d) is not the template" % info.index, self.id)
        span = ctx.argument_span()
        if span is not None:
            arg_span = ctx.parsed.span(arg.value)
            if not arg_span.overlaps(span) and arg_span != span:
                raise NoSafeFix("the dangerous argument is not the template expression", self.id)

    def _render_call(self, parsed: cstutil.ParsedSource, call: cst.Call, kind: str) -> cst.Call:
        """The ``.render(...)`` call of a ``Template(...)``/``from_string(...)`` sink (``call`` itself for Flask)."""
        if kind == "flask":
            return call
        if kind == "from-string":
            self._check_jinja_environment(parsed, call)
        attr = parsed.parent_of(call)
        if not (isinstance(attr, cst.Attribute) and attr.value is call and attr.attr.value == "render"):
            raise NoSafeFix("the template object is not rendered right where it is created: the render context "
                            "cannot be extended safely", self.id)
        outer = parsed.parent_of(attr)
        if not (isinstance(outer, cst.Call) and outer.func is attr):
            raise NoSafeFix("the template's render attribute is not called directly", self.id)
        return outer

    def _check_jinja_environment(self, parsed: cstutil.ParsedSource, call: cst.Call) -> None:
        func = call.func
        assert isinstance(func, cst.Attribute)
        env = func.value
        dotted = cstutil.dotted_name(env) or ""
        if dotted.endswith("jinja_env"):
            return
        if isinstance(env, cst.Call) and parsed.imported_name(env.func) in JINJA_ENVIRONMENTS:
            return
        if isinstance(env, cst.Name):
            scope = parsed.scope_of(env)
            try:
                assigns = list(scope[env.value]) if scope is not None else []
            except Exception:
                assigns = []
            if len(assigns) == 1 and isinstance(assigns[0].node, cst.Name):
                target = parsed.parent_of(assigns[0].node)
                assign = parsed.parent_of(target) if isinstance(target, cst.AssignTarget) else None
                if isinstance(assign, cst.Assign) and isinstance(assign.value, cst.Call) \
                        and parsed.imported_name(assign.value.func) in JINJA_ENVIRONMENTS:
                    return
        raise NoSafeFix("from_string() is not provably a Jinja2 environment (Mako/Django/other engines differ)",
                        self.id)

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
        target_call: cst.Call = info["target_call"]
        encoding: str = info["encoding"]
        arg: cst.Arg = info["arg"][1]

        expr = arg.value
        local: Optional[LocalAssignment] = None
        if isinstance(expr, cst.Name):
            local = resolve_single_use(parsed, expr, self.id)
            build_expr: cst.BaseExpression = local.value
        else:
            build_expr = expr
        template_expr, items, notes = self._plan(parsed, build_expr, bool(params["escape"]), target_call, kind,
                                                 encoding)
        if local is not None:
            local.check_moved([v for _, v in items], self.id)
        if local is not None:
            pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = [
                (local.value, template_expr),
                (target_call, self._with_context(parsed, kind, target_call, items)),
            ]
        else:
            # the template expression is nested in the call that receives the context: substitute it first
            with_context = self._with_context(parsed, kind, target_call, items)
            replaced = with_context.visit(cstutil._Replace({id(expr): template_expr}))
            pairs = [(target_call, replaced)]
        module = cstutil.replace_nodes(parsed.module, pairs)
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    # -- decomposition -----------------------------------------------------------------------
    def _plan(self, parsed: cstutil.ParsedSource, expr: cst.BaseExpression, escape: bool, target_call: cst.Call,
              kind: str, encoding: str) -> Tuple[cst.BaseExpression, List[Tuple[str, cst.BaseExpression]], List[str]]:
        """``(new template expression, context items, notes)`` for the template build ``expr``."""
        try:
            build = cstutil.analyze_string_build(expr, parsed.imported_name)
        except cstutil.NotStringBuild as exc:
            raise NoSafeFix("the template text is not built from constant text (%s): there is no constant "
                            "template to keep" % exc, self.id)
        except cstutil.StringFormError as exc:
            raise NoSafeFix("the template expression cannot be decomposed safely: %s" % exc, self.id)
        if cstutil.comments_in(expr):
            raise NoSafeFix("comments inside the template expression would be lost", self.id)
        if build.kind == "literal":
            raise NoSafeFix("the template is a constant string: nothing to fix", self.id)
        if not any(p.kind == "lit" and p.text for p in build.parts):
            raise NoSafeFix("the template text is entirely request data: there is no constant template to keep",
                            self.id)
        if any(p.conversion == "int" for p in build.expressions) and builtin_shadowed(parsed, expr, "int"):
            raise NoSafeFix("the builtin 'int' is shadowed at the call site", self.id)

        const_text = "".join(p.text for p in build.parts if p.kind == "lit")
        used = set(RESERVED_KEYS)
        for span in _CODE_SPANS.findall(const_text):
            used.update(_WORD.findall(span))
        used.update(a.keyword.value for a in target_call.args if a.keyword is not None)
        used.update(self._django_keys(target_call))

        operands: List[cst.BaseExpression] = []
        items: List[Tuple[str, cst.BaseExpression]] = []
        pending = ""
        prefix_text = ""
        parts = list(build.parts)
        for idx, part in enumerate(parts):
            if part.kind == "lit":
                pending += part.text
                prefix_text += part.text
                continue
            assert part.node is not None
            if part.pre_quoted:
                raise NoSafeFix("a shell-quoted operand in a template is not understood", self.id)
            node = part.node
            const_value = module_string_constant(parsed, node) if isinstance(node, cst.Name) else None
            if const_value is not None:
                # a module-level string constant is developer text, not request data: keep it in the template
                if pending:
                    operands.append(template_literal(pending, build.quote, encoding))
                    pending = ""
                operands.append(node)
                prefix_text += const_value
                continue
            if not is_pure(node, parsed):
                raise NoSafeFix("an interpolated expression may have side effects (%s): its evaluation cannot be "
                                "moved into the render call" % parsed.code_for(node)[:40], self.id)
            state = text_state(prefix_text)
            if state != "text":
                raise NoSafeFix("the request value is placed inside template %s: it is template code, not data"
                                % {"expr": "{{ }} expression", "stmt": "{% %} statement",
                                   "comment": "comment"}.get(state, state), self.id)
            if _RAW.search(prefix_text):
                raise NoSafeFix("the request value is near a raw/verbatim block", self.id)
            before = prefix_text[-1:]
            nxt = ""
            for later in parts[idx + 1:]:
                if later.kind != "lit":
                    break
                if later.text:
                    nxt = later.text[:1]
                    break
            if before == "{" or nxt == "}":
                raise NoSafeFix("the request value touches a brace of the template text", self.id)
            key = self._key_for(node, used, [k for k, _ in items])
            used.add(key)
            value: cst.BaseExpression = node
            if part.conversion == "int":
                value = cstutil.call_node(cst.Name("int"), [node])
            pending += "{{ %s%s }}" % (key, "" if escape else "|safe")
            items.append((key, value))
        if not items:
            raise NoSafeFix("the template has no request-controlled interpolation to move into the context",
                            self.id)
        if pending or not operands:
            operands.append(template_literal(pending, build.quote, encoding))
        if not operands[1:] and isinstance(operands[0], cst.SimpleString) and kind != "django":
            error = _jinja_parse_error(cstutil.literal_value(operands[0]) or "")
            if error:
                raise NoSafeFix("the rewritten template is not valid Jinja2: %s" % error, self.id)
        template_expr: cst.BaseExpression = operands[0] if len(operands) == 1 else cstutil.add_chain(operands)
        notes = ["request values are no longer part of the template source: template syntax in them is "
                 "rendered as text"]
        if not escape:
            notes.append("values keep their original raw output via the |safe filter")
        elif kind in ("flask", "django"):
            notes.append("values are rendered through the engine's autoescape (HTML special characters are "
                         "encoded instead of being emitted raw)")
        return template_expr, items, notes

    @staticmethod
    def _django_keys(target_call: cst.Call) -> Set[str]:
        """Literal keys of a ``render(Context({...}))`` dict literal (those must not be reused as keys)."""
        keys: Set[str] = set()
        for arg in target_call.args:
            ctx_call = arg.value
            if isinstance(ctx_call, cst.Call) and ctx_call.args and isinstance(ctx_call.args[0].value, cst.Dict):
                for el in ctx_call.args[0].value.elements:
                    lit = cstutil.literal_value(el.key) if isinstance(el, cst.DictElement) else None
                    if lit is not None:
                        keys.add(lit)
        return keys

    def _key_for(self, node: cst.BaseExpression, used: Set[str], taken: Sequence[str]) -> str:
        candidates: List[str] = []
        if isinstance(node, cst.Name):
            candidates.append(node.value)
        elif isinstance(node, cst.Attribute):
            candidates.append(node.attr.value)
        elif isinstance(node, cst.Call) and node.args:
            first = cstutil.literal_value(node.args[0].value)
            if first is not None:
                candidates.append(first)
        for cand in candidates:
            if _is_simple_name(cand) and cand not in used and cand not in taken and not cand.startswith("_"):
                return cand
        n = 1
        while True:
            cand = "value" if n == 1 else "value_%d" % n
            if cand not in used and cand not in taken:
                return cand
            n += 1

    # -- context insertion -------------------------------------------------------------------
    def _with_context(self, parsed: cstutil.ParsedSource, kind: str, target: cst.Call,
                      items: Sequence[Tuple[str, cst.BaseExpression]]) -> cst.Call:
        if kind != "django":
            return append_keywords(target, items)
        # django: render(Context({...})) / render(Context())
        if len(target.args) != 1 or target.args[0].keyword is not None or target.args[0].star:
            raise NoSafeFix("the Django render() context is not a single positional Context(...)", self.id)
        ctx_arg = target.args[0]
        ctx_call = ctx_arg.value
        if not (isinstance(ctx_call, cst.Call) and parsed.imported_name(ctx_call.func) in DJANGO_CONTEXTS):
            raise NoSafeFix("the Django render() context is not a literal Context(...)", self.id)
        quote = '"'
        if ctx_call.args and isinstance(ctx_call.args[0].value, cst.Dict):
            for el in ctx_call.args[0].value.elements:
                if isinstance(el, cst.DictElement):
                    quote = cstutil._quote_of(el.key) or quote
                    break
        entries = [cst.DictElement(key=cstutil.string_node(k, quote), value=v,
                                   comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
                   for k, v in items]
        entries[-1] = entries[-1].with_changes(comma=cst.MaybeSentinel.DEFAULT)
        if not ctx_call.args:
            new_ctx = ctx_call.with_changes(args=[cst.Arg(value=cst.Dict(elements=entries))])
        else:
            first = ctx_call.args[0]
            if first.keyword is not None or first.star or len(ctx_call.args) != 1 \
                    or not isinstance(first.value, cst.Dict):
                raise NoSafeFix("the Django Context(...) argument is not a dict literal", self.id)
            if any(not isinstance(e, cst.DictElement) for e in first.value.elements):
                raise NoSafeFix("the Django context dict uses ** unpacking", self.id)
            existing = list(first.value.elements)
            for e in existing:
                lit = cstutil.literal_value(e.key) if isinstance(e, cst.DictElement) else None
                if lit is not None and lit in {k for k, _ in items}:
                    raise NoSafeFix("the Django context already defines %r" % lit, self.id)
            if existing:
                last = existing[-1]
                if not isinstance(last.comma, cst.Comma):
                    existing[-1] = last.with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
                merged = existing + entries
            else:
                merged = entries
            new_ctx = ctx_call.with_changes(args=[first.with_changes(value=first.value.with_changes(elements=merged))])
        return target.with_changes(args=[ctx_arg.with_changes(value=new_ctx)])

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        return []


OPERATOR = FixedTemplateOperator()
