"""LibCST helpers shared by the fix operators.

Purpose
    Everything an operator needs to locate a finding's sink in a module, reason about how a string is
    built, and edit the tree without disturbing anything it did not mean to touch.

Invariants
    * **Format preserving.**  Edits are node replacements on the LibCST tree (never text splicing), so
      comments, blank lines, trailing whitespace, CRLF/LF mixes, tabs, a BOM and a ``coding:`` cookie
      survive.  ``ParsedSource.text.encode(ParsedSource.encoding) == ParsedSource.raw``.
    * **Byte vs character columns.**  ``ast`` (and therefore every ``FindingDescriptor`` span) counts
      UTF-8 *byte* offsets; LibCST counts *characters*.  :class:`Span` is always in bytes; the helpers
      convert per line.
    * **Never guess.**  Locating a call that is ambiguous raises :class:`SpanError`; a string that is
      not a recognisable build form raises :class:`StringFormError`; names that cannot be bound safely
      raise :class:`ImportConflict`.  Callers turn these into ``NoSafeFix``.
    * **Idempotent additions.**  :func:`add_module_import` and :func:`add_module_function` never
      duplicate what is already there and never move or reorder existing statements.
    * Pure functions over immutable LibCST trees; no I/O.  Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
import string
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

import libcst as cst
from libcst.metadata import (
    CodeRange,
    ImportAssignment,
    MetadataWrapper,
    ParentNodeProvider,
    PositionProvider,
    QualifiedNameProvider,
    QualifiedNameSource,
    ScopeProvider,
)

_LINE_SPLIT = re.compile(r"\r\n|\r|\n")


class SpanError(Exception):
    """A sink call could not be located unambiguously."""


class StringFormError(Exception):
    """An expression is not a string-building form this module can decompose."""


class NotStringBuild(StringFormError):
    """The expression is not a string-building form at all (a name, a call, a conditional...)."""


class ImportConflict(Exception):
    """A name needed by an edit is already bound to something else."""


class Span(NamedTuple):
    """A source span: 1-based lines, 0-based UTF-8 BYTE columns (``ast`` convention)."""

    line: int
    col: int
    end_line: int
    end_col: int

    def contains(self, other: "Span") -> bool:
        return (self.line, self.col) <= (other.line, other.col) and (other.end_line, other.end_col) <= (
            self.end_line, self.end_col)

    def overlaps(self, other: "Span") -> bool:
        return (self.line, self.col) < (other.end_line, other.end_col) and (other.line, other.col) < (
            self.end_line, self.end_col)


# --------------------------------------------------------------------------------------------
# parsing and positions
# --------------------------------------------------------------------------------------------

def _resolve_lazy(value: Any) -> Any:
    return value() if callable(value) else value


class ParsedSource:
    """A parsed module plus lazily computed metadata (positions, scopes, qualified names)."""

    def __init__(self, raw: bytes, module: cst.Module, wrapper: MetadataWrapper) -> None:
        self.raw = raw
        self.module = module
        self.wrapper = wrapper
        self.encoding: str = module.encoding
        self.text: str = module.code
        self.lines: List[str] = _LINE_SPLIT.split(self.text)
        self._pos: Optional[Any] = None
        self._scopes: Optional[Any] = None
        self._qnames: Optional[Any] = None
        self._parents: Optional[Any] = None
        self._calls: Optional[List[Tuple[cst.Call, Span]]] = None

    # -- positions ---------------------------------------------------------------------------
    def _positions(self) -> Any:
        if self._pos is None:
            self._pos = self.wrapper.resolve(PositionProvider)
        return self._pos

    def byte_col(self, line: int, char_col: int) -> int:
        try:
            text = self.lines[line - 1]
        except IndexError:
            return char_col
        return len(text[:char_col].encode("utf-8", "surrogatepass"))

    def char_col(self, line: int, byte_col: int) -> int:
        """Character column for a UTF-8 byte offset on ``line`` (clamped to the line length)."""
        try:
            text = self.lines[line - 1]
        except IndexError:
            return byte_col
        acc = 0
        for idx, ch in enumerate(text):
            if acc >= byte_col:
                return idx
            acc += len(ch.encode("utf-8", "surrogatepass"))
        return len(text)

    def span(self, node: cst.CSTNode) -> Span:
        rng: CodeRange = self._positions()[node]
        return Span(rng.start.line, self.byte_col(rng.start.line, rng.start.column),
                    rng.end.line, self.byte_col(rng.end.line, rng.end.column))

    # -- metadata ----------------------------------------------------------------------------
    def scope_of(self, node: cst.CSTNode) -> Any:
        if self._scopes is None:
            self._scopes = self.wrapper.resolve(ScopeProvider)
        return self._scopes.get(node)

    def parent_of(self, node: cst.CSTNode) -> Optional[cst.CSTNode]:
        if self._parents is None:
            self._parents = self.wrapper.resolve(ParentNodeProvider)
        return self._parents.get(node)

    def qualified_names(self, expr: cst.CSTNode) -> Set[Tuple[str, str]]:
        """``{(qualified name, source)}`` where source is ``IMPORT``/``BUILTIN``/``LOCAL``."""
        if self._qnames is None:
            self._qnames = self.wrapper.resolve(QualifiedNameProvider)
        found = self._qnames.get(expr)
        if found is None:
            return set()
        return {(q.name, q.source.name) for q in _resolve_lazy(found)}

    def imported_name(self, expr: cst.CSTNode) -> Optional[str]:
        """The fully qualified imported name of ``expr`` (``subprocess.run`` for ``sp.run`` after
        ``import subprocess as sp``), or ``None`` when it is not unambiguously an import."""
        names = self.qualified_names(expr)
        imports = {n for n, src in names if src == QualifiedNameSource.IMPORT.name}
        if len(imports) == 1 and all(src == QualifiedNameSource.IMPORT.name for _, src in names):
            return next(iter(imports))
        return None

    def is_builtin(self, name_node: cst.Name) -> bool:
        """True when ``name_node`` resolves to the Python builtin of that name (not shadowed)."""
        names = self.qualified_names(name_node)
        return bool(names) and all(src == QualifiedNameSource.BUILTIN.name for _, src in names)

    # -- calls -------------------------------------------------------------------------------
    def calls(self) -> List[Tuple[cst.Call, Span]]:
        if self._calls is None:
            found: List[Tuple[cst.Call, Span]] = []
            parsed = self

            class _Collect(cst.CSTVisitor):
                def visit_Call(self, node: cst.Call) -> None:
                    found.append((node, parsed.span(node)))

            self.module.visit(_Collect())
            self._calls = found
        return self._calls

    def code_for(self, node: cst.CSTNode) -> str:
        return self.module.code_for_node(node)


def parse_source(source: Union[bytes, str]) -> ParsedSource:
    """Parse ``source`` (bytes honour a BOM and a ``coding:`` cookie).  Invalid code raises ``ValueError``."""
    raw = source.encode("utf-8") if isinstance(source, str) else bytes(source)
    try:
        module = cst.parse_module(raw)
    except Exception as exc:
        raise ValueError("cannot parse source: %s" % (str(exc).splitlines()[0] if str(exc) else type(exc).__name__))
    wrapper = MetadataWrapper(module, unsafe_skip_copy=True)
    return ParsedSource(raw, module, wrapper)


def locate_call(
    parsed: ParsedSource,
    line: int,
    col: Optional[int] = None,
    end_line: Optional[int] = None,
    end_col: Optional[int] = None,
    accept: Optional[Callable[[cst.Call], bool]] = None,
) -> cst.Call:
    """The one call bound to a finding's sink span.

    Resolution order: exact span (``col`` known) -> calls that *start* on ``line`` -> calls that merely
    cover ``line``; the first tier with exactly one acceptable call wins; several in the winning tier
    are ambiguous and refused (:class:`SpanError`).
    """
    cands = [(c, s) for c, s in parsed.calls() if (accept is None or accept(c)) and s.line <= line <= s.end_line]
    if not cands:
        raise SpanError("no acceptable call expression covers line %d" % line)
    if col is not None:
        exact = [(c, s) for c, s in cands if s.line == line and s.col == col
                 and (end_col is None or (s.end_line, s.end_col) == (end_line or line, end_col))]
        if len(exact) == 1:
            return exact[0][0]
        if len(exact) > 1:
            raise SpanError("%d calls share the span at %d:%d" % (len(exact), line, col))
    starting = [(c, s) for c, s in cands if s.line == line]
    tier = starting or cands
    if len(tier) == 1:
        return tier[0][0]
    # nested acceptable calls: prefer none - never guess
    raise SpanError("ambiguous: %d acceptable calls at line %d" % (len(tier), line))


def find_nodes_by_span(parsed: ParsedSource, span: Span,
                       types: Tuple[type, ...] = (cst.BaseExpression,)) -> List[cst.CSTNode]:
    """Every node of one of ``types`` whose span equals ``span`` (UTF-8 byte columns), outermost first.

    Several nodes can share a span (``(x)`` and ``x``; a statement and its only expression), hence the list.
    """
    out: List[cst.CSTNode] = []
    for node in parsed._positions():
        if isinstance(node, types) and parsed.span(node) == span:
            out.append(node)
    return out


def find_node_by_span(parsed: ParsedSource, span: Span,
                      types: Tuple[type, ...] = (cst.BaseExpression,)) -> cst.CSTNode:
    """The outermost node of ``types`` with exactly ``span``; :class:`SpanError` when there is none."""
    found = find_nodes_by_span(parsed, span, types)
    if not found:
        raise SpanError("no node of the requested type spans %d:%d-%d:%d" % tuple(span))
    return found[0]


def dotted_name(expr: cst.CSTNode) -> Optional[str]:
    """``a.b.c`` for a Name/Attribute chain, else ``None``."""
    if isinstance(expr, cst.Name):
        return expr.value
    if isinstance(expr, cst.Attribute):
        base = dotted_name(expr.value)
        return None if base is None else base + "." + expr.attr.value
    return None


# --------------------------------------------------------------------------------------------
# tree editing
# --------------------------------------------------------------------------------------------

class _Replace(cst.CSTTransformer):
    def __init__(self, mapping: Dict[int, cst.CSTNode]) -> None:
        super().__init__()
        self._mapping = mapping

    def on_leave(self, original_node: Any, updated_node: Any) -> Any:
        new = self._mapping.get(id(original_node))
        return updated_node if new is None else new


def replace_nodes(module: cst.Module, pairs: Sequence[Tuple[cst.CSTNode, cst.CSTNode]]) -> cst.Module:
    """Replace each ``old`` (matched by identity within ``module``) by ``new``.  Raises ``KeyError``
    when an ``old`` node is not part of ``module``."""
    mapping = {id(old): new for old, new in pairs}
    seen: Set[int] = set()

    class _Counting(_Replace):
        def on_leave(self, original_node: Any, updated_node: Any) -> Any:
            if id(original_node) in mapping:
                seen.add(id(original_node))
            return super().on_leave(original_node, updated_node)

    result = module.visit(_Counting(mapping))
    if len(seen) != len(mapping):
        raise KeyError("node to replace is not part of the module")
    return result  # type: ignore[return-value]


def replace_node(module: cst.Module, old: cst.CSTNode, new: cst.CSTNode) -> cst.Module:
    return replace_nodes(module, [(old, new)])


def comments_in(node: cst.CSTNode) -> List[str]:
    """Every comment inside ``node`` (an edit that replaces the node would drop them)."""
    found: List[str] = []

    class _C(cst.CSTVisitor):
        def visit_Comment(self, c: cst.Comment) -> None:
            found.append(c.value)

    node.visit(_C())
    return found


# -- literals --------------------------------------------------------------------------------

def py_string_literal(text: str, quote: str = '"', encoding: str = "utf-8") -> str:
    """Source text of a plain (non-f, non-raw) string literal for ``text`` using ``quote``.

    Printable characters are kept as they are when ``encoding`` can represent them (so non-ASCII
    sources stay readable); everything else becomes an escape.
    """
    if quote not in ("'", '"'):
        raise ValueError("quote must be ' or \"")
    out: List[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == quote:
            out.append("\\" + quote)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append("\\x%02x" % ord(ch))
        elif ch.isprintable() and _encodable(ch, encoding):
            out.append(ch)
        elif ord(ch) <= 0xFF:
            out.append("\\x%02x" % ord(ch))
        elif ord(ch) <= 0xFFFF:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append("\\U%08x" % ord(ch))
    return quote + "".join(out) + quote


def _encodable(ch: str, encoding: str) -> bool:
    try:
        ch.encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def string_node(text: str, quote: str = '"', encoding: str = "utf-8") -> cst.SimpleString:
    return cst.SimpleString(py_string_literal(text, quote, encoding))


def call_node(func: cst.BaseExpression, args: Sequence[cst.BaseExpression]) -> cst.Call:
    return cst.Call(func=func, args=[cst.Arg(value=a) for a in args])


def attribute_node(base: str, *names: str) -> cst.BaseExpression:
    expr: cst.BaseExpression = cst.Name(base)
    for n in names:
        expr = cst.Attribute(value=expr, attr=cst.Name(n))
    return expr


_LOW_PRECEDENCE = (
    cst.BinaryOperation, cst.BooleanOperation, cst.UnaryOperation, cst.Comparison, cst.IfExp, cst.Lambda,
    cst.NamedExpr, cst.Yield, cst.Await, cst.Tuple, cst.GeneratorExp,
)


def parenthesize_operand(expr: cst.BaseExpression) -> cst.BaseExpression:
    """``expr`` safe to use as an operand of ``+`` (parenthesised unless atomic or already so)."""
    if expr.lpar:
        return expr
    if isinstance(expr, _LOW_PRECEDENCE):
        return expr.with_changes(lpar=[cst.LeftParen()], rpar=[cst.RightParen()])
    return expr


def add_chain(operands: Sequence[cst.BaseExpression]) -> cst.BaseExpression:
    """``a + b + c`` from operands (each parenthesised when needed)."""
    if not operands:
        raise ValueError("no operands")
    expr = parenthesize_operand(operands[0])
    for nxt in operands[1:]:
        expr = cst.BinaryOperation(left=expr, operator=cst.Add(), right=parenthesize_operand(nxt))
    return expr


# -- imports and module-level insertions ------------------------------------------------------

@dataclass(frozen=True)
class ImportPlan:
    local_name: str        # the name the module is (or will be) bound to at the use site
    needs_insert: bool     # a new ``import <module>`` statement must be added


def _import_alias_matches(alias: cst.ImportAlias, module_name: str) -> bool:
    return dotted_name(alias.name) == module_name


def _top_level_imports(module: cst.Module, module_name: str) -> List[str]:
    """Local names bound by top-level ``import <module_name> [as x]`` statements (plain first)."""
    plain: List[str] = []
    aliased: List[str] = []
    for stmt in module.body:
        if not isinstance(stmt, cst.SimpleStatementLine):
            continue
        for small in stmt.body:
            if not isinstance(small, cst.Import):
                continue
            for alias in small.names:
                if _import_alias_matches(alias, module_name):
                    if alias.asname is None:
                        plain.append(module_name)
                    else:
                        name = dotted_name(alias.asname.name)  # type: ignore[arg-type]
                        if name:
                            aliased.append(name)
    return plain + aliased


def _assignments_at(parsed: ParsedSource, at: cst.CSTNode, name: str) -> List[Any]:
    scope = parsed.scope_of(at)
    if scope is None:
        return []
    try:
        return list(scope[name])
    except Exception:
        return []


def _is_import_of(assignment: Any, module_name: str) -> bool:
    if not isinstance(assignment, ImportAssignment):
        return False
    node = assignment.node
    if not isinstance(node, cst.Import):
        return False
    return any(_import_alias_matches(a, module_name) for a in node.names)


def plan_module_import(parsed: ParsedSource, module_name: str, at: cst.CSTNode) -> ImportPlan:
    """Decide how to reach ``module_name`` from the node ``at`` without clashing with other bindings.

    Reuses an existing top-level ``import module_name [as x]`` (when ``x`` is not rebound at the use
    site); otherwise a new plain import is needed, which requires that the plain name is not bound by
    anything else there.  Raises :class:`ImportConflict` when no safe name exists.
    """
    for local in _top_level_imports(parsed.module, module_name):
        assigns = _assignments_at(parsed, at, local)
        if assigns and all(_is_import_of(a, module_name) for a in assigns):
            return ImportPlan(local, False)
    assigns = _assignments_at(parsed, at, module_name)
    if assigns:
        if all(_is_import_of(a, module_name) for a in assigns):
            return ImportPlan(module_name, False)  # already imported at/above the use site
        raise ImportConflict("the name %r is already bound to something else at the use site" % module_name)
    return ImportPlan(module_name, True)


def leading_block_end(module: cst.Module) -> int:
    """Index in ``module.body`` after the docstring and the leading run of import statements."""
    idx = 0
    body = module.body
    if body and isinstance(body[0], cst.SimpleStatementLine) and len(body[0].body) == 1 \
            and isinstance(body[0].body[0], cst.Expr) \
            and isinstance(body[0].body[0].value, (cst.SimpleString, cst.ConcatenatedString)):
        idx = 1
    last = idx
    while last < len(body):
        stmt = body[last]
        if isinstance(stmt, cst.SimpleStatementLine) and stmt.body \
                and all(isinstance(s, (cst.Import, cst.ImportFrom)) for s in stmt.body):
            last += 1
            continue
        break
    return last


def add_module_import(module: cst.Module, module_name: str) -> cst.Module:
    """Add ``import <module_name>`` after the leading import block unless a plain top-level import
    exists already (idempotent).  ``from __future__`` imports stay first."""
    if module_name in _top_level_imports(module, module_name):
        return module
    stmt = cst.parse_statement("import %s\n" % module_name)
    return _insert_statement(module, stmt, blank_before=0, blank_after=0)


def _leading_blank_count(stmt: cst.BaseStatement) -> int:
    n = 0
    for line in getattr(stmt, "leading_lines", ()):
        if line.comment is None:
            n += 1
        else:
            break
    return n


def _insert_statement(module: cst.Module, stmt: cst.BaseStatement, *, blank_before: int,
                      blank_after: int) -> cst.Module:
    if not module.body:
        module = module.with_changes(has_trailing_newline=True)
    body = list(module.body)
    at = leading_block_end(module)
    if blank_before:
        stmt = stmt.with_changes(leading_lines=[cst.EmptyLine() for _ in range(blank_before)])
    body.insert(at, stmt)
    if blank_after and at + 1 < len(body):
        nxt = body[at + 1]
        have = _leading_blank_count(nxt)
        if have < blank_after:
            extra = [cst.EmptyLine() for _ in range(blank_after - have)]
            body[at + 1] = nxt.with_changes(leading_lines=extra + list(nxt.leading_lines))
    return module.with_changes(body=body)


def add_module_function(module: cst.Module, source: str) -> cst.Module:
    """Insert the top-level function defined by ``source`` after the imports (PEP 8 spacing).

    Idempotent for an identical existing definition; raises :class:`ImportConflict` when the name is
    taken by something different.
    """
    new_def = cst.parse_statement(source.rstrip("\n") + "\n")
    if not isinstance(new_def, cst.FunctionDef):
        raise ValueError("source must define exactly one function")
    name = new_def.name.value
    wanted = module.code_for_node(new_def.with_changes(leading_lines=()))
    for stmt in module.body:
        defines = _defined_name(stmt)
        if defines != name:
            continue
        if isinstance(stmt, cst.FunctionDef) \
                and module.code_for_node(stmt.with_changes(leading_lines=())) == wanted:
            return module
        raise ImportConflict("the name %r is already defined differently in this module" % name)
    return _insert_statement(module, new_def, blank_before=2, blank_after=2)


def _defined_name(stmt: cst.CSTNode) -> Optional[str]:
    if isinstance(stmt, (cst.FunctionDef, cst.ClassDef)):
        return stmt.name.value
    if isinstance(stmt, cst.SimpleStatementLine):
        for small in stmt.body:
            if isinstance(small, cst.Assign):
                for t in small.targets:
                    if isinstance(t.target, cst.Name):
                        return t.target.value
            elif isinstance(small, cst.AnnAssign) and isinstance(small.target, cst.Name):
                return small.target.value
    return None


def module_binds(module: cst.Module, name: str) -> bool:
    """True when ``name`` is bound at module level by a def/class/assignment/import."""
    for stmt in module.body:
        if _defined_name(stmt) == name:
            return True
        if isinstance(stmt, cst.SimpleStatementLine):
            for small in stmt.body:
                if isinstance(small, cst.Import):
                    for alias in small.names:
                        bound = (dotted_name(alias.asname.name) if alias.asname  # type: ignore[arg-type]
                                 else (dotted_name(alias.name) or "").split(".")[0])
                        if bound == name:
                            return True
                elif isinstance(small, cst.ImportFrom) and not isinstance(small.names, cst.ImportStar):
                    for alias in small.names:
                        bound = (dotted_name(alias.asname.name) if alias.asname  # type: ignore[arg-type]
                                 else dotted_name(alias.name))
                        if bound == name:
                            return True
    return False


# --------------------------------------------------------------------------------------------
# call-argument helpers
# --------------------------------------------------------------------------------------------

def get_arg(call: cst.Call, index: int = 0, keyword: Optional[str] = None) -> Optional[Tuple[int, cst.Arg]]:
    """``(position in call.args, Arg)`` for the positional ``index`` or the keyword ``keyword``."""
    positional = -1
    for pos, arg in enumerate(call.args):
        if arg.star:
            return None  # cannot index past a star-arg reliably
        if arg.keyword is None:
            positional += 1
            if positional == index and keyword is None:
                return pos, arg
        elif keyword is not None and arg.keyword.value == keyword:
            return pos, arg
    return None


def has_star_args(call: cst.Call) -> bool:
    return any(bool(a.star) for a in call.args)


def keyword_args(call: cst.Call) -> Dict[str, Tuple[int, cst.Arg]]:
    return {a.keyword.value: (i, a) for i, a in enumerate(call.args) if a.keyword is not None and not a.star}


def positional_args(call: cst.Call) -> List[cst.Arg]:
    return [a for a in call.args if a.keyword is None and not a.star]


def remove_arg(call_args: Sequence[cst.Arg], position: int) -> List[cst.Arg]:
    """``call_args`` without the argument at ``position``, keeping punctuation and line breaks sane.

    A removed *last* argument hands its trailing comma/whitespace to its predecessor, so
    ``f(a, shell=True)`` -> ``f(a)`` and a multi-line call keeps its closing-paren indentation.
    """
    args = list(call_args)
    removed = args.pop(position)
    if position == len(call_args) - 1 and args:
        prev = args[-1]
        trailing = removed.comma
        if isinstance(trailing, cst.Comma):
            args[-1] = prev.with_changes(comma=trailing)
        else:
            args[-1] = prev.with_changes(comma=cst.MaybeSentinel.DEFAULT,
                                         whitespace_after_arg=removed.whitespace_after_arg)
    return args


# --------------------------------------------------------------------------------------------
# string-building decomposition
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Part:
    """One piece of a built string: constant text, or an interpolated expression.

    ``conversion`` records how the original code turned the value into text: ``'str'`` (f-string,
    ``%s``, ``.format``: ``str()``/``format()``), ``'int'`` (``%d``) or ``'none'`` (an operand of ``+``,
    which must already be a ``str``).  ``pre_quoted`` marks an expression that was wrapped in
    ``shlex.quote`` (already unwrapped here).
    """

    kind: str                                   # "lit" | "expr"
    text: str = ""
    node: Optional[cst.BaseExpression] = None
    origin: str = ""                            # f-string | concat | percent | format | literal
    conversion: str = "none"
    pre_quoted: bool = False


@dataclass
class StringBuild:
    kind: str                                   # f-string|concat|percent|format|implicit-concat|literal
    parts: List[Part]
    quote: str = '"'
    node: Optional[cst.BaseExpression] = None

    @property
    def expressions(self) -> List[Part]:
        return [p for p in self.parts if p.kind == "expr"]

    @property
    def literal_text(self) -> str:
        return "".join(p.text for p in self.parts if p.kind == "lit")

    def skeleton(self, marker: str = "{}") -> str:
        """The constant text with every interpolation replaced by ``marker``."""
        return "".join(p.text if p.kind == "lit" else marker for p in self.parts)


def literal_value(node: cst.CSTNode) -> Optional[str]:
    """The ``str`` value of a (possibly implicitly concatenated) plain string literal, else ``None``."""
    if isinstance(node, cst.SimpleString):
        try:
            value = node.evaluated_value
        except Exception:
            return None
        return value if isinstance(value, str) else None
    if isinstance(node, cst.ConcatenatedString):
        left = literal_value(node.left)
        right = literal_value(node.right)
        return None if left is None or right is None else left + right
    return None


def _quote_of(node: cst.CSTNode) -> Optional[str]:
    if isinstance(node, cst.SimpleString):
        body = node.value.lstrip("rRbBuU")
        return body[0] if body and body[0] in "'\"" else None
    if isinstance(node, cst.FormattedString):
        for ch in node.start:
            if ch in "'\"":
                return ch
        return None
    if isinstance(node, cst.ConcatenatedString):
        return _quote_of(node.left) or _quote_of(node.right)
    if isinstance(node, cst.BinaryOperation):
        return _quote_of(node.left) or _quote_of(node.right)
    if isinstance(node, cst.Call) and isinstance(node.func, cst.Attribute):
        return _quote_of(node.func.value)
    return None


def is_known_str(expr: cst.BaseExpression, parsed: Optional[ParsedSource] = None) -> bool:
    """True when ``expr`` is statically a ``str`` (a literal, an f-string or ``str(...)``)."""
    if literal_value(expr) is not None or isinstance(expr, cst.FormattedString):
        return True
    if isinstance(expr, cst.Call) and isinstance(expr.func, cst.Name) and expr.func.value == "str" \
            and len(expr.args) == 1 and not expr.args[0].star and expr.args[0].keyword is None:
        return parsed is None or parsed.is_builtin(expr.func)
    return False


_FORBIDDEN_INTERPOLATION = (
    cst.Tuple, cst.List, cst.Dict, cst.Set, cst.ListComp, cst.SetComp, cst.DictComp, cst.GeneratorExp,
    cst.Lambda, cst.Yield, cst.NamedExpr, cst.StarredElement,
)


def _pure(expr: cst.BaseExpression) -> bool:
    if isinstance(expr, (cst.Name, cst.Integer, cst.Float, cst.SimpleString)):
        return True
    if isinstance(expr, cst.Attribute):
        return _pure(expr.value)
    return False


class _Flattener:
    def __init__(self, qualify: Optional[Callable[[cst.BaseExpression], Optional[str]]]) -> None:
        self._qualify = qualify

    # -- entry -------------------------------------------------------------------------------
    def build(self, expr: cst.BaseExpression) -> StringBuild:
        parts = self._merge(self._flat(expr, top=True))
        kind = self._kind(expr)
        return StringBuild(kind=kind, parts=parts, quote=_quote_of(expr) or '"', node=expr)

    @staticmethod
    def _kind(expr: cst.BaseExpression) -> str:
        if isinstance(expr, cst.FormattedString):
            return "f-string"
        if isinstance(expr, cst.ConcatenatedString):
            return "implicit-concat"
        if isinstance(expr, cst.BinaryOperation):
            return "percent" if isinstance(expr.operator, cst.Modulo) else "concat"
        if isinstance(expr, cst.Call):
            return "format"
        return "literal"

    @staticmethod
    def _merge(parts: List[Part]) -> List[Part]:
        out: List[Part] = []
        for p in parts:
            if p.kind == "lit" and out and out[-1].kind == "lit":
                out[-1] = Part(kind="lit", text=out[-1].text + p.text, origin=out[-1].origin)
            elif p.kind == "lit" and p.text == "":
                continue
            else:
                out.append(p)
        return out

    # -- recursion ---------------------------------------------------------------------------
    def _flat(self, expr: cst.BaseExpression, top: bool = False) -> List[Part]:
        lit = literal_value(expr)
        if lit is not None:
            return [Part(kind="lit", text=lit, origin="literal")]
        if isinstance(expr, cst.SimpleString):
            raise StringFormError("bytes literal in a command string")
        if isinstance(expr, cst.ConcatenatedString):
            return self._flat(expr.left) + self._flat(expr.right)
        if isinstance(expr, cst.FormattedString):
            return self._fstring(expr)
        if isinstance(expr, cst.BinaryOperation) and isinstance(expr.operator, cst.Add):
            return self._add(expr, top)
        if isinstance(expr, cst.BinaryOperation) and isinstance(expr.operator, cst.Modulo):
            lhs = literal_value(expr.left)
            if lhs is None:
                if top:
                    raise NotStringBuild("left operand of %% is not a string literal")
                return [self._opaque(expr, "concat", "none")]
            return self._percent(lhs, expr.right)
        if isinstance(expr, cst.Call) and isinstance(expr.func, cst.Attribute) \
                and expr.func.attr.value == "format" and literal_value(expr.func.value) is not None:
            return self._format(literal_value(expr.func.value) or "", expr)
        if top:
            raise NotStringBuild("not a recognisable string-building expression")
        return [self._opaque(expr, "concat", "none")]

    def _opaque(self, expr: cst.BaseExpression, origin: str, conversion: str) -> Part:
        if isinstance(expr, _FORBIDDEN_INTERPOLATION):
            raise StringFormError("interpolated expression is not a simple value (%s)" % type(expr).__name__)
        quoted = self._unwrap_quote(expr)
        if quoted is not None:
            return Part(kind="expr", node=quoted, origin=origin, conversion="none", pre_quoted=True)
        return Part(kind="expr", node=expr, origin=origin, conversion=conversion)

    def _unwrap_quote(self, expr: cst.BaseExpression) -> Optional[cst.BaseExpression]:
        if not (isinstance(expr, cst.Call) and len(expr.args) == 1 and expr.args[0].keyword is None
                and not expr.args[0].star):
            return None
        name = self._qualify(expr.func) if self._qualify else dotted_name(expr.func)
        if name in ("shlex.quote", "pipes.quote"):
            return expr.args[0].value
        return None

    def _add(self, expr: cst.BinaryOperation, top: bool) -> List[Part]:
        left = self._flat(expr.left, top=False) if self._stringish(expr.left) else [
            self._opaque(expr.left, "concat", "none")]
        right = self._flat(expr.right, top=False) if self._stringish(expr.right) else [
            self._opaque(expr.right, "concat", "none")]
        parts = left + right
        if not any(p.kind == "lit" for p in parts):
            if top:
                raise NotStringBuild("concatenation without any constant text")
            return [self._opaque(expr, "concat", "none")]
        return parts

    def _stringish(self, expr: cst.BaseExpression) -> bool:
        """True when ``expr`` itself is a string-building form (so it can be flattened)."""
        if literal_value(expr) is not None or isinstance(expr, (cst.FormattedString, cst.ConcatenatedString)):
            return True
        if isinstance(expr, cst.BinaryOperation):
            if isinstance(expr.operator, cst.Add):
                return self._stringish(expr.left) or self._stringish(expr.right)
            if isinstance(expr.operator, cst.Modulo):
                return literal_value(expr.left) is not None
        if isinstance(expr, cst.Call) and isinstance(expr.func, cst.Attribute) \
                and expr.func.attr.value == "format":
            return literal_value(expr.func.value) is not None
        return False

    # -- f-strings ---------------------------------------------------------------------------
    @staticmethod
    def _fstring_text(node: cst.FormattedString, piece: str) -> str:
        end = node.end
        prefix = node.start[: len(node.start) - len(end)].replace("f", "").replace("F", "")
        fixed = piece.replace("{{", "{").replace("}}", "}")
        try:
            value = ast.literal_eval(prefix + end + fixed + end)
        except Exception:
            raise StringFormError("cannot evaluate f-string text %r" % piece[:30])
        if not isinstance(value, str):
            raise StringFormError("bytes f-string text")
        return value

    def _fstring(self, node: cst.FormattedString) -> List[Part]:
        out: List[Part] = []
        for part in node.parts:
            if isinstance(part, cst.FormattedStringText):
                out.append(Part(kind="lit", text=self._fstring_text(node, part.value), origin="f-string"))
                continue
            assert isinstance(part, cst.FormattedStringExpression)
            if part.equal is not None:
                raise StringFormError("f-string '=' (self-documenting) field")
            if part.format_spec:
                raise StringFormError("f-string field with a format spec")
            if part.conversion not in (None, "s"):
                raise StringFormError("f-string !%s conversion" % part.conversion)
            inner = part.expression
            value = literal_value(inner)
            if value is not None:
                out.append(Part(kind="lit", text=value, origin="f-string"))
            elif isinstance(inner, cst.Integer) and not inner.lpar:
                out.append(Part(kind="lit", text=str(inner.evaluated_value), origin="f-string"))
            else:
                out.append(self._opaque(inner, "f-string", "str"))
        return out

    # -- % formatting ------------------------------------------------------------------------
    def _percent(self, fmt: str, rhs: cst.BaseExpression) -> List[Part]:
        pieces: List[Tuple[str, str]] = []   # ("lit", text) | ("spec", conv)
        i = 0
        buf: List[str] = []
        while i < len(fmt):
            ch = fmt[i]
            if ch != "%":
                buf.append(ch)
                i += 1
                continue
            if i + 1 >= len(fmt):
                raise StringFormError("incomplete %-format")
            nxt = fmt[i + 1]
            if nxt == "%":
                buf.append("%")
            elif nxt in "sdi":
                if buf:
                    pieces.append(("lit", "".join(buf)))
                    buf = []
                pieces.append(("spec", "int" if nxt in "di" else "str"))
            else:
                raise StringFormError("unsupported %%-conversion %r" % ("%" + nxt))
            i += 2
        if buf:
            pieces.append(("lit", "".join(buf)))
        specs = [c for kind, c in pieces if kind == "spec"]
        if isinstance(rhs, cst.Tuple):
            args: List[cst.BaseExpression] = []
            for el in rhs.elements:
                if not isinstance(el, cst.Element):
                    raise StringFormError("starred element in %-format arguments")
                args.append(el.value)
        elif isinstance(rhs, cst.Dict):
            raise StringFormError("mapping argument for %-format")
        else:
            args = [rhs]
        if len(args) != len(specs):
            raise StringFormError("%-format argument count does not match the placeholders")
        out: List[Part] = []
        it = iter(args)
        for kind, value in pieces:
            if kind == "lit":
                out.append(Part(kind="lit", text=value, origin="percent"))
                continue
            arg = next(it)
            lit = literal_value(arg)
            if lit is not None and value == "str":
                out.append(Part(kind="lit", text=lit, origin="percent"))
            else:
                out.append(self._opaque(arg, "percent", value))
        return out

    # -- str.format --------------------------------------------------------------------------
    def _format(self, fmt: str, call: cst.Call) -> List[Part]:
        positional: List[cst.BaseExpression] = []
        keywords: Dict[str, cst.BaseExpression] = {}
        order: List[Tuple[str, Union[int, str]]] = []
        for arg in call.args:
            if arg.star:
                raise StringFormError("star-arguments in str.format")
            if arg.keyword is None:
                if keywords:
                    raise StringFormError("positional after keyword in str.format")
                order.append(("pos", len(positional)))
                positional.append(arg.value)
            else:
                order.append(("kw", arg.keyword.value))
                keywords[arg.keyword.value] = arg.value
        try:
            fields = list(string.Formatter().parse(fmt))
        except ValueError as exc:
            raise StringFormError("invalid format string: %s" % exc)
        out: List[Part] = []
        used: List[Tuple[str, Union[int, str]]] = []
        auto = 0
        manual = False
        for literal, field_name, spec, conversion in fields:
            if literal:
                out.append(Part(kind="lit", text=literal, origin="format"))
            if field_name is None:
                continue
            if spec:
                raise StringFormError("format field with a format spec")
            if conversion not in (None, "s"):
                raise StringFormError("format field with !%s conversion" % conversion)
            if "." in field_name or "[" in field_name:
                raise StringFormError("format field with attribute/index access")
            if field_name == "":
                if manual:
                    raise StringFormError("mixed automatic and manual field numbering")
                key: Tuple[str, Union[int, str]] = ("pos", auto)
                auto += 1
            elif field_name.isdigit():
                if auto:
                    raise StringFormError("mixed automatic and manual field numbering")
                manual = True
                key = ("pos", int(field_name))
            else:
                key = ("kw", field_name)
            if key[0] == "pos":
                if int(key[1]) >= len(positional):
                    raise StringFormError("format field refers to a missing positional argument")
                arg = positional[int(key[1])]
            else:
                if key[1] not in keywords:
                    raise StringFormError("format field refers to a missing keyword argument")
                arg = keywords[str(key[1])]
            used.append(key)
            lit = literal_value(arg)
            if lit is not None:
                out.append(Part(kind="lit", text=lit, origin="format"))
            else:
                out.append(self._opaque(arg, "format", "str"))
        if set(used) != set(order):
            raise StringFormError("str.format has unused arguments")
        exprs = {k: (positional[k[1]] if k[0] == "pos" else keywords[str(k[1])]) for k in order}  # type: ignore[index]
        impure = [k for k in order if not _pure(exprs[k])]
        if impure:
            if len(used) != len(set(used)) and any(used.count(k) > 1 for k in impure):
                raise StringFormError("an impure argument of str.format is used more than once")
            first_use = [order.index(k) for k in used if k in impure]
            if first_use != sorted(first_use):
                raise StringFormError("str.format uses impure arguments out of order")
        return out


def analyze_string_build(
    expr: cst.BaseExpression,
    qualify: Optional[Callable[[cst.BaseExpression], Optional[str]]] = None,
) -> StringBuild:
    """Decompose ``expr`` into constant text and interpolated expressions.

    Recognised: f-strings, ``+`` chains, ``"..." % x``/``% (a, b)`` (``%s``/``%d``/``%i`` only),
    ``"...".format(...)`` (plain ``{}``/``{0}``/``{name}`` fields) and implicit concatenation, nested
    arbitrarily.  ``shlex.quote(x)`` operands are unwrapped (``Part.pre_quoted``).  Raises
    :class:`StringFormError` for anything else (never a partial answer).
    """
    return _Flattener(qualify).build(expr)


def detect_string_form(expr: cst.BaseExpression) -> Optional[str]:
    """The build form of ``expr`` (``f-string``, ``concat``, ``percent``, ``format``,
    ``implicit-concat``, ``literal``), or ``None`` when it is not a recognisable string build."""
    try:
        return analyze_string_build(expr).kind
    except StringFormError:
        return None
