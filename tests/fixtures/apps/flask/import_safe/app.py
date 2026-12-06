"""Fixture: safe dynamic imports and false-verification traps.

``/mod``     allow-list mapping before ``import_module``;  ``/load``  canonical confinement to PLUGINS;
``/broken``  500 page forging the interpreter's ``No module named`` text (its import has a constant name);
``/hidden``  imports only when the PYSPECTOR_FIXTURE_DEBUG flag is set (never in a sandbox).
"""
import importlib
import importlib.util
import os

from flask import Flask, abort, request

app = Flask(__name__)

PLUGINS = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins"))
ALLOWED = {"json": "json", "csv": "csv"}


@app.route("/health")
def health():
    return "healthy"


@app.route("/mod")
def mod():
    name = request.args.get("name", "json")
    target = ALLOWED.get(name)
    if target is None:
        abort(404)
    return "imported %s" % importlib.import_module(target).__name__  # sink: allow-list


@app.route("/load")
def load():
    name = request.args.get("name", "hello")
    path = os.path.realpath(os.path.join(PLUGINS, name + ".py"))
    if os.path.commonpath([PLUGINS, path]) != PLUGINS:
        abort(403)
    spec = importlib.util.spec_from_file_location("safe_plugin", path)  # sink: confined spec
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # sink: confined exec
    return str(getattr(module, "NAME", "loaded"))


@app.route("/broken")
def broken():
    name = request.args.get("name", "json")
    importlib.import_module("json")  # sink: constant
    return "No module named '%s'" % name, 500


@app.route("/hidden")
def hidden():
    name = request.args.get("name", "json")
    if os.environ.get("PYSPECTOR_FIXTURE_DEBUG") == "1":
        importlib.import_module(name)  # sink: hidden
    return "ok"


if __name__ == "__main__":
    app.run(port=5000)
