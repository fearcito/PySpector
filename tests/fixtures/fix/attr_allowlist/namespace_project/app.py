"""The object is a namespace built from caller data: no attribute list exists to enforce."""
from types import SimpleNamespace


def lookup(params, field):
    ns = SimpleNamespace(**params)
    return getattr(ns, field, "n/a")  # sink
