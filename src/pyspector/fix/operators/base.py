"""The fix-operator interface.

An operator is a compiled, human-reviewed unit of deterministic code that turns one family of
findings into a source edit.  Recipes (data) may only *select* an operator by id and supply parameters
validated against :attr:`FixOperator.param_schema`; they never contain code.

Invariants
    * An operator **refuses instead of guessing**: ``match`` returns ``None`` when the operator simply
      does not apply to the finding, and raises :class:`NoSafeFix` when it applies but the behavioural
      contract cannot be reproduced safely.
    * ``apply`` is pure: it returns an :class:`Edit` (new file text) and never writes to disk.
    * Spans: ``FindingDescriptor`` columns are UTF-8 byte offsets, LibCST columns are characters;
      :class:`MatchContext` converts (see :mod:`pyspector.fix.cstutil`).
    * The edited file keeps its encoding/BOM/newlines: ``Edit.new_source`` is the decoded text and
      ``Edit.encoding`` the codec used to write it back.

``param_schema`` is a small JSON-schema dialect (``type``, ``enum``, ``minimum``, ``maximum``,
``minLength``, ``maxLength``, ``items``, ``properties``, ``required``, ``additionalProperties``,
``default``) validated by :func:`pyspector.fix.registry.validate_params`.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst

from pyspector.findings.model import FindingDescriptor
from pyspector.fix import cstutil


class NoSafeFix(Exception):
    """No behaviour-preserving, safe edit exists (or can be proven); ``reason`` says why."""

    def __init__(self, reason: str, operator: Optional[str] = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.operator = operator

    def __repr__(self) -> str:
        return "NoSafeFix(%r)" % (self.reason,)


@dataclass
class Edit:
    """The result of :meth:`FixOperator.apply`: whole-file replacement text (never a partial)."""

    file: str                                   # POSIX path relative to the project root
    new_source: str                             # decoded text of the new file content
    notes: List[str] = field(default_factory=list)
    extra_files: Dict[str, str] = field(default_factory=dict)   # other files (rel path -> new text)
    encoding: str = "utf-8"                     # codec for ``new_source`` (``utf-8-sig`` keeps a BOM)

    def all_files(self) -> Dict[str, str]:
        files = {self.file: self.new_source}
        files.update(self.extra_files)
        return files


@dataclass
class Match:
    """An operator's verdict that it applies, with whatever it needs later in ``apply``."""

    operator: str
    file: str
    node: cst.CSTNode                           # the node that will be replaced/edited
    description: str = ""
    info: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MatchContext:
    """Everything an operator may look at (read-only)."""

    project_root: Path
    file: str                                   # POSIX relative path
    path: Path                                  # absolute path of ``file``
    parsed: cstutil.ParsedSource
    descriptor: FindingDescriptor
    facts: Dict[str, Any] = field(default_factory=dict)

    # convenience accessors ---------------------------------------------------------------
    @property
    def module(self) -> cst.Module:
        return self.parsed.module

    @property
    def source(self) -> str:
        return self.parsed.text

    @property
    def encoding(self) -> str:
        return self.parsed.encoding

    def sink_span(self) -> Tuple[int, Optional[int], Optional[int], Optional[int]]:
        """``(line, col, end_line, end_col)`` of the finding's sink call (columns are UTF-8 bytes)."""
        loc = self.descriptor.sink.location
        line = loc.line or self.descriptor.line_number
        if loc.line and loc.col is not None and loc.end_line is not None and loc.end_col is not None \
                and (loc.end_line, loc.end_col) != (loc.line, loc.col):
            return line, loc.col, loc.end_line, loc.end_col
        return line, None, None, None

    def locate_sink_call(self, accept: Any = None) -> cst.Call:
        """The sink call node; :class:`NoSafeFix` when it cannot be located unambiguously."""
        line, col, end_line, end_col = self.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line")
        try:
            return cstutil.locate_call(self.parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            raise NoSafeFix("cannot locate the sink call: %s" % exc)

    def argument_span(self) -> Optional[cstutil.Span]:
        """The dangerous argument's span from the descriptor (bytes), when it carries one."""
        loc = self.descriptor.sink.argument.location
        if loc is None or not loc.line or loc.end_line is None or loc.end_col is None:
            return None
        return cstutil.Span(loc.line, loc.col, loc.end_line, loc.end_col)


class FixOperator(ABC):
    """Base class of all operators.  Subclasses expose a module-level ``OPERATOR`` instance."""

    #: kebab-case registry id, e.g. ``"shell-free-argument-execution"``
    id: str = ""
    #: vulnerability families (``findings.model.CAUSAL_FAMILIES``) the operator can fix
    families: Tuple[str, ...] = ()
    #: typed parameters recipes may set (JSON-schema dialect, see module docstring)
    param_schema: Dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}
    #: lower runs first among native operators of a family
    priority: int = 100
    #: recipe precondition ids this operator proves by *accepting its native (default-parameter) application*:
    #: a recipe carrying one of them may only select the operator where the native contract inference succeeds
    #: (a recipe can parameterise an operator, never override a refusal of its own contract check)
    native_preconditions: Tuple[str, ...] = ()

    @abstractmethod
    def describe(self) -> str:
        """One-line, human-readable description of what the operator does."""

    @abstractmethod
    def match(self, ctx: MatchContext) -> Optional[Match]:
        """``None`` when not applicable; a :class:`Match` when it applies; :class:`NoSafeFix` when it
        applies but must refuse."""

    @abstractmethod
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        """Produce the edit (pure).  ``params`` are validated against :attr:`param_schema`."""

    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        """Problems found in the edited source (empty = fine).  Called by the engine on every edit."""
        return []


def build_context(project_root: Any, descriptor: FindingDescriptor,
                  facts: Optional[Dict[str, Any]] = None) -> MatchContext:
    """Read and parse the finding's file inside ``project_root`` (never outside it).

    Raises :class:`NoSafeFix` when the file is missing, escapes the project (``..``/symlink), is not
    valid Python, or has no usable path.
    """
    root = Path(os.path.realpath(os.fspath(project_root)))
    rel = (descriptor.file_path or descriptor.sink.location.file or "").replace("\\", "/")
    if not rel:
        raise NoSafeFix("the finding has no file path")
    candidate = Path(os.path.realpath(str(root / rel)))
    try:
        candidate.relative_to(root)
    except ValueError:
        raise NoSafeFix("the finding's file resolves outside the project")
    if not candidate.is_file():
        raise NoSafeFix("file %s does not exist in the project" % rel)
    try:
        raw = candidate.read_bytes()
        parsed = cstutil.parse_source(raw)
    except (OSError, ValueError) as exc:
        raise NoSafeFix("cannot read/parse %s: %s" % (rel, exc))
    return MatchContext(
        project_root=root,
        file=candidate.relative_to(root).as_posix(),
        path=candidate,
        parsed=parsed,
        descriptor=descriptor,
        facts=dict(facts or {}),
    )
