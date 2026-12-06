"""Fixture (vulnerable, fixable): the module to import is chosen by the request.

``/mod`` imports ``name`` with ``importlib.import_module``.  The application keeps a visible registry of its
plugin modules (``PLUGINS``), which the import-allowlist operator turns into the allowlist.
"""
import importlib

from flask import Flask, request

app = Flask(__name__)

PLUGINS = ("json", "csv")


def load_plugin(name):
    return importlib.import_module(name)  # sink


@app.route("/health")
def health():
    return "healthy"


@app.route("/mod")
def mod():
    name = request.args.get("name", "json")
    module = load_plugin(name)
    return "imported %s" % module.__name__


if __name__ == "__main__":
    app.run(port=5000)
