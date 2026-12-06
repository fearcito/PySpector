"""Static symbol tables for the Django adapter: modules, functions, classes and name resolution.

Everything here is **static**: files are parsed with :mod:`ast` and resolved through the project's
directory layout (:class:`~pyspector.verify.adapters.common.ModuleIndex`); nothing is imported or
executed (ARCHITECTURE 1.5).

What it provides
----------------
* :class:`ModuleInfo` / :class:`ClassInfo`: one parsed project module with its functions, classes
  (bases, methods, class attributes), module-level assignments and star imports;
* :class:`Symbols`: resolution of a dotted name used in a module to a project function / class /
  variable / module or to an *external* origin (``django.views.generic.TemplateView``), following
  ``from x import y``, ``import x.y as z``, relative imports, package re-exports and ``import *``
  (depth- and cycle-limited), class MROs over project classes, and Django ``settings`` values
  (following ``from .base import *`` chains).

Invariants: every method is total on malformed input (returns ``None`` / an empty list); results are
deterministic (sorted traversal); recursion is bounded so import cycles and self-referencing classes
terminate.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.verify.adapters import common as C

#: Maximum depth when following re-exports / star imports / class bases.
MAX_FOLLOW = 8
#: Maximum number of project files parsed for one application.
MAX_FILES = 8000


@dataclass
class ClassInfo:
    """A class definition of a project module."""

    mod: "ModuleInfo"
    node: ast.ClassDef
    qualname: str
    bases: List[Optional[str]]                                   # dotted base names (None when not a name)
    methods: Dict[str, C.FuncInfo] = field(default_factory=dict)
    attrs: Dict[str, ast.expr] = field(default_factory=dict)     # class-body ``name = expr``

    @property
    def name(self) -> str:
        return self.node.name

    @property
    def line(self) -> int:
        return self.node.lineno

    @property
    def end_line(self) -> int:
        return getattr(self.node, "end_lineno", None) or self.node.lineno

    @property
    def key(self) -> Tuple[str, str]:
        return (self.mod.rel, self.qualname)


@dataclass
class ModuleInfo:
    """One parsed project module."""

    path: Path
    rel: str
    tree: ast.Module
    source: str
    imports: Dict[str, C.ImportRef]
    funcs: Dict[str, C.FuncInfo] = field(default_factory=dict)         # qualname -> function/method/nested
    top_funcs: Dict[str, C.FuncInfo] = field(default_factory=dict)     # module-level functions by name
    classes: Dict[str, ClassInfo] = field(default_factory=dict)        # qualname -> class (nested ones too)
    top_vars: Dict[str, List[ast.expr]] = field(default_factory=dict)  # module-level assignments, in order
    star_imports: List[Tuple[str, Optional[Path]]] = field(default_factory=list)
    django_star: bool = False                                           # star import from django.urls & co


@dataclass
class Sym:
    """Result of resolving a name: exactly one of the payload fields is set according to ``kind``."""

    kind: str                                  # func | class | var | module | external
    mod: Optional[ModuleInfo] = None           # defining module (func/class/var) or the module itself
    func: Optional[C.FuncInfo] = None
    cls: Optional[ClassInfo] = None
    value: Optional[ast.expr] = None           # var: the (last) assigned expression
    origin: Optional[str] = None               # external: dotted origin ("django.urls.path")
    name: Optional[str] = None                 # the defining module-level / class-level name


def _store_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        out: List[str] = []
        for elt in target.elts:
            out.extend(_store_names(elt))
        return out
    return []


class Symbols:
    """Parsed modules of one application directory and name resolution between them."""

    def __init__(self, project_root: Path, app_dir: str = ".") -> None:
        self.root = Path(project_root).resolve()
        self.app_dir = app_dir
        self.base = C.safe_join(self.root, app_dir) or self.root
        self.index = C.ModuleIndex(self.root, app_dir)
        self.consts = C.ProjectConsts(self.index)
        self.modules: Dict[str, ModuleInfo] = {}
        self.files: List[Path] = list(C.iter_python_files(self.base, limit=MAX_FILES))

    # -- module loading ------------------------------------------------------------------------
    def module(self, path: Optional[Path]) -> Optional[ModuleInfo]:
        """The parsed module at ``path`` (``None`` when unreadable, unparsable or outside the project)."""
        if path is None:
            return None
        resolved = Path(path).resolve()
        key = str(resolved)
        if key in self.modules:
            return self.modules[key]
        try:
            resolved.relative_to(self.root)
        except ValueError:
            return None
        tree = C.parse_python(resolved)
        source = C.read_text(resolved)
        if tree is None or source is None:
            return None
        mod = ModuleInfo(path=resolved, rel=C.rel_posix(resolved, self.root), tree=tree, source=source,
                         imports=self.index.module_imports(resolved))
        self.modules[key] = mod
        self._scan(mod)
        return mod

    def load_all(self) -> None:
        for path in self.files:
            self.module(path)

    def _scan(self, mod: ModuleInfo) -> None:
        for fi in C.iter_functions(mod.tree):
            mod.funcs[fi.qualname] = fi
        for node in mod.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                mod.top_funcs[node.name] = mod.funcs.get(node.name) or C.FuncInfo(node=node, qualname=node.name)
        self._scan_classes(mod, mod.tree.body, "")
        self._scan_vars(mod, mod.tree.body)
        self._scan_stars(mod, mod.tree.body)

    def _scan_classes(self, mod: ModuleInfo, body: Sequence[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                qual = prefix + node.name
                ci = ClassInfo(mod=mod, node=node, qualname=qual,
                               bases=[C.dotted_name(b) for b in node.bases])
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        fi = mod.funcs.get(qual + "." + sub.name)
                        if fi is not None:
                            ci.methods[sub.name] = fi
                    elif isinstance(sub, ast.Assign):
                        for t in sub.targets:
                            for name in _store_names(t):
                                ci.attrs[name] = sub.value
                    elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.value is not None:
                        ci.attrs[sub.target.id] = sub.value
                mod.classes[qual] = ci
                self._scan_classes(mod, node.body, qual + ".")
            elif isinstance(node, (ast.If, ast.Try, ast.With)):
                for attr in ("body", "orelse", "finalbody"):
                    sub_body = getattr(node, attr, None)
                    if isinstance(sub_body, list):
                        self._scan_classes(mod, sub_body, prefix)
                for handler in getattr(node, "handlers", []) or []:
                    self._scan_classes(mod, handler.body, prefix)

    def _scan_vars(self, mod: ModuleInfo, body: Sequence[ast.stmt]) -> None:
        for node in body:
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    for name in _store_names(t):
                        mod.top_vars.setdefault(name, []).append(node.value)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                mod.top_vars.setdefault(node.target.id, []).append(node.value)
            elif isinstance(node, (ast.If, ast.Try, ast.With)):
                for attr in ("body", "orelse", "finalbody"):
                    sub_body = getattr(node, attr, None)
                    if isinstance(sub_body, list):
                        self._scan_vars(mod, sub_body)
                for handler in getattr(node, "handlers", []) or []:
                    self._scan_vars(mod, handler.body)

    def _scan_stars(self, mod: ModuleInfo, body: Sequence[ast.stmt]) -> None:
        for node in body:
            if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
                absolute = self.index.absolute_module(mod.path, node.module, node.level)
                if absolute is None:
                    continue
                if absolute.split(".")[0] == "django" and absolute.startswith(("django.urls", "django.conf.urls")):
                    mod.django_star = True
                mod.star_imports.append((absolute, self.index.file_for_module(absolute)))
            elif isinstance(node, (ast.If, ast.Try, ast.With)):
                for attr in ("body", "orelse", "finalbody"):
                    sub_body = getattr(node, attr, None)
                    if isinstance(sub_body, list):
                        self._scan_stars(mod, sub_body)
                for handler in getattr(node, "handlers", []) or []:
                    self._scan_stars(mod, handler.body)

    # -- name resolution -----------------------------------------------------------------------
    def lookup_top(self, mod: ModuleInfo, name: str, depth: int = 0, _seen: Optional[Set[Tuple[str, str]]] = None
                   ) -> Optional[Sym]:
        """What the module-level name ``name`` of ``mod`` is: a definition here, a re-export, or a star import."""
        seen = _seen if _seen is not None else set()
        marker = (mod.rel, name)
        if depth > MAX_FOLLOW or marker in seen:
            return None
        seen.add(marker)
        if name in mod.top_funcs:
            return Sym("func", mod=mod, func=mod.top_funcs[name], name=name)
        if name in mod.classes:
            return Sym("class", mod=mod, cls=mod.classes[name], name=name)
        if name in mod.top_vars and mod.top_vars[name]:
            return Sym("var", mod=mod, value=mod.top_vars[name][-1], name=name)
        ref = mod.imports.get(name)
        if ref is not None:
            return self._from_ref(mod, ref, [], depth + 1, seen)
        for _absolute, file in mod.star_imports:
            target = self.module(file)
            if target is not None:
                found = self.lookup_top(target, name, depth + 1, seen)
                if found is not None:
                    return found
        return None

    def _from_ref(self, mod: ModuleInfo, ref: C.ImportRef, rest: List[str], depth: int,
                  seen: Set[Tuple[str, str]]) -> Optional[Sym]:
        if ref.file is None:
            origin = ref.module + ("." + ref.name if ref.name else "") + ("." + ".".join(rest) if rest else "")
            return Sym("external", origin=origin)
        target = self.module(ref.file)
        if target is None:
            return None
        if ref.is_module:
            return self._walk_module(target, ref.module, rest, depth, seen)
        found = self.lookup_top(target, ref.name or "", depth, seen)
        if found is None:
            return None
        return self._descend(found, rest, depth, seen)

    def _walk_module(self, target: ModuleInfo, module_name: str, rest: List[str], depth: int,
                     seen: Set[Tuple[str, str]]) -> Optional[Sym]:
        """``rest`` is the attribute path below a module (sub-modules first, then a top-level name)."""
        cur, cur_name = target, module_name
        parts = list(rest)
        while parts:
            sub_file = self.index.file_for_module(cur_name + "." + parts[0])
            sub = self.module(sub_file) if sub_file is not None else None
            if sub is None:
                break
            # a name defined by the package itself wins over a same-named submodule
            if parts[0] in cur.top_funcs or parts[0] in cur.classes or parts[0] in cur.top_vars:
                break
            cur, cur_name = sub, cur_name + "." + parts[0]
            parts = parts[1:]
        if not parts:
            return Sym("module", mod=cur)
        found = self.lookup_top(cur, parts[0], depth + 1, seen)
        if found is None:
            return None
        return self._descend(found, parts[1:], depth, seen)

    def _descend(self, sym: Sym, rest: List[str], depth: int, seen: Set[Tuple[str, str]]) -> Optional[Sym]:
        """Resolve ``rest`` (attributes) below a resolved symbol."""
        if not rest:
            return sym
        if sym.kind == "external":
            return Sym("external", origin=(sym.origin or "") + "." + ".".join(rest))
        if sym.kind == "module" and sym.mod is not None:
            return self._walk_module(sym.mod, self.index.module_name(sym.mod.path) or "", rest, depth, seen)
        if sym.kind == "class" and sym.cls is not None:
            nested = sym.cls.qualname + "." + rest[0]
            if nested in sym.cls.mod.classes and len(rest) == 1:
                return Sym("class", mod=sym.cls.mod, cls=sym.cls.mod.classes[nested])
            if rest[0] in sym.cls.methods and len(rest) == 1:
                return Sym("func", mod=sym.cls.mod, func=sym.cls.methods[rest[0]])
            if rest[0] in sym.cls.attrs and len(rest) == 1:
                return Sym("var", mod=sym.cls.mod, value=sym.cls.attrs[rest[0]], name=rest[0])
        return None

    def resolve(self, mod: ModuleInfo, dotted: Optional[str]) -> Optional[Sym]:
        """Resolve a (possibly dotted) name used at module level of ``mod``."""
        if not dotted:
            return None
        parts = dotted.split(".")
        head = parts[0]
        seen: Set[Tuple[str, str]] = set()
        local = None
        if head in mod.top_funcs or head in mod.classes or head in mod.top_vars:
            local = self.lookup_top(mod, head, 0, seen)
        if local is not None:
            return self._descend(local, parts[1:], 0, seen)
        ref = mod.imports.get(head)
        if ref is not None:
            return self._from_ref(mod, ref, parts[1:], 1, seen)
        for _absolute, file in mod.star_imports:
            target = self.module(file)
            if target is not None:
                found = self.lookup_top(target, head, 1, seen)
                if found is not None:
                    return self._descend(found, parts[1:], 1, seen)
        return None

    def origin(self, mod: ModuleInfo, dotted: Optional[str]) -> Optional[str]:
        """External dotted origin of a name (``None`` when it is a project symbol or unknown)."""
        sym = self.resolve(mod, dotted)
        return sym.origin if sym is not None and sym.kind == "external" else None

    # -- classes -------------------------------------------------------------------------------
    def base_syms(self, ci: ClassInfo) -> List[Sym]:
        out: List[Sym] = []
        for base in ci.bases:
            sym = self.resolve(ci.mod, base) if base else None
            if sym is not None:
                out.append(sym)
        return out

    def class_chain(self, ci: ClassInfo) -> List[ClassInfo]:
        """``ci`` followed by its project base classes (depth first, left to right, no duplicates)."""
        out: List[ClassInfo] = []
        seen: Set[Tuple[str, str]] = set()

        def visit(c: ClassInfo, depth: int) -> None:
            if c.key in seen or depth > MAX_FOLLOW:
                return
            seen.add(c.key)
            out.append(c)
            for sym in self.base_syms(c):
                if sym.kind == "class" and sym.cls is not None:
                    visit(sym.cls, depth + 1)

        visit(ci, 0)
        return out

    def external_bases(self, ci: ClassInfo) -> List[str]:
        """Origins of every non-project base class anywhere in the chain (``rest_framework.views.APIView``)."""
        out: List[str] = []
        for c in self.class_chain(ci):
            for sym in self.base_syms(c):
                if sym.kind == "external" and sym.origin and sym.origin not in out:
                    out.append(sym.origin)
        return out

    def external_base_names(self, ci: ClassInfo) -> Set[str]:
        """Last segments of :meth:`external_bases` (``{"APIView", "LoginRequiredMixin"}``)."""
        return {o.rsplit(".", 1)[-1] for o in self.external_bases(ci)}

    def class_attr(self, ci: ClassInfo, name: str) -> Optional[Tuple[ClassInfo, ast.expr]]:
        for c in self.class_chain(ci):
            if name in c.attrs:
                return c, c.attrs[name]
        return None

    def class_method(self, ci: ClassInfo, name: str) -> Optional[Tuple[ClassInfo, C.FuncInfo]]:
        for c in self.class_chain(ci):
            if name in c.methods:
                return c, c.methods[name]
        return None

    def resolve_class_expr(self, mod: ModuleInfo, expr: Optional[ast.AST]) -> Optional[ClassInfo]:
        """The project class an expression (``Name``/``Attribute``) refers to, or ``None``."""
        dotted = C.dotted_name(expr) if expr is not None else None
        sym = self.resolve(mod, dotted) if dotted else None
        if sym is not None and sym.kind == "class":
            return sym.cls
        return None

    # -- values --------------------------------------------------------------------------------
    def eval_in(self, mod: ModuleInfo, node: Optional[ast.AST]) -> Any:
        """Evaluate a constant expression in the context of ``mod`` (``C.UNKNOWN`` when not constant)."""
        return self.consts.evaluator(mod.path).eval(node)

    # -- settings ------------------------------------------------------------------------------
    def settings_node(self, mod: ModuleInfo, name: str, depth: int = 0,
                      _seen: Optional[Set[str]] = None) -> Optional[Tuple[ModuleInfo, ast.expr]]:
        """The expression assigned to the settings variable ``name`` in ``mod`` or (following
        ``from .base import *`` chains) in the modules it star-imports.  A local assignment wins."""
        seen = _seen if _seen is not None else set()
        if mod.rel in seen or depth > MAX_FOLLOW:
            return None
        seen.add(mod.rel)
        if name in mod.top_vars and mod.top_vars[name]:
            return mod, mod.top_vars[name][-1]
        for _absolute, file in reversed(mod.star_imports):
            target = self.module(file)
            if target is not None:
                found = self.settings_node(target, name, depth + 1, seen)
                if found is not None:
                    return found
        return None

    def settings_value(self, mod: ModuleInfo, name: str) -> Any:
        """Constant value of a settings variable (``C.UNKNOWN`` when absent or not constant)."""
        found = self.settings_node(mod, name)
        if found is None:
            return C.UNKNOWN
        return self.eval_in(found[0], found[1])

    def settings_defined(self, mod: ModuleInfo, name: str) -> bool:
        return self.settings_node(mod, name) is not None

    def settings_chain(self, mod: ModuleInfo, _seen: Optional[Set[str]] = None, depth: int = 0) -> List[ModuleInfo]:
        """``mod`` plus every module it star-imports (transitively), in resolution order."""
        seen = _seen if _seen is not None else set()
        out: List[ModuleInfo] = []
        if mod.rel in seen or depth > MAX_FOLLOW:
            return out
        seen.add(mod.rel)
        out.append(mod)
        for _absolute, file in mod.star_imports:
            target = self.module(file)
            if target is not None:
                out.extend(self.settings_chain(target, seen, depth + 1))
        return out


_IDENT_PATH = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")


def is_module_name(value: object) -> bool:
    """Is ``value`` a plain dotted Python module name (what ``DJANGO_SETTINGS_MODULE`` must be)?"""
    return isinstance(value, str) and bool(_IDENT_PATH.match(value))
