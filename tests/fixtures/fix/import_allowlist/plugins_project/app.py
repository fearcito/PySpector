"""A report renderer that loads its output plugins by name from the ``reports`` package."""
import importlib


def render(kind, data):
    plugin = importlib.import_module("reports." + kind)  # sink
    return plugin.render(data)
