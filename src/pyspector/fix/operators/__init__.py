"""Allowlisted fix operators: one module per operator family, each exposing ``OPERATOR``.

Modules are auto-discovered by :mod:`pyspector.fix.registry` (``pkgutil.iter_modules``); add a new
operator by adding a new file, never by editing a shared registry.  See ``base.FixOperator``.
"""
