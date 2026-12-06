"""Fixture: loading Python files by attacker-chosen path (dynamic-import family).

``/load``   passes the query value to ``spec_from_file_location`` (a direct path);
``/plugin`` loads ``PLUGINS/<name>.py`` and executes it with ``exec_module`` (joined root + literal suffix).
"""
import importlib.util
import os

from flask import Flask, request

app = Flask(__name__)

PLUGINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")


@app.route("/health")
def health():
    return "healthy"


def run(path):
    spec = importlib.util.spec_from_file_location("dyn_plugin", path)  # sink: helper spec
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # sink: helper exec
    return getattr(module, "NAME", "loaded")


@app.route("/load")
def load():
    return str(run(request.args.get("file", os.path.join(PLUGINS, "hello.py"))))


@app.route("/plugin")
def plugin():
    name = request.args.get("name", "hello")
    path = os.path.join(PLUGINS, name + ".py")
    spec = importlib.util.spec_from_file_location("plugin_" + "x", path)  # sink: plugin spec
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # sink: plugin exec
    return str(getattr(module, "NAME", "loaded"))


if __name__ == "__main__":
    app.run(port=5000)
