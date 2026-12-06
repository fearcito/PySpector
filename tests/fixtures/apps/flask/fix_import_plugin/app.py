"""Fixture (vulnerable, fixable): a plugin file is loaded from ``plugins/<name>.py`` and executed.

The base directory is a module constant and the file name is followed by a literal ``.py``: the operator can
restrict the attacker part to a plain file-name token.
"""
import importlib.util
import os

from flask import Flask, request

app = Flask(__name__)

PLUGINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins")


@app.route("/health")
def health():
    return "healthy"


@app.route("/plugin")
def plugin():
    name = request.args.get("name", "hello")
    path = os.path.join(PLUGINS, name + ".py")
    spec = importlib.util.spec_from_file_location("plugin_x", path)  # sink: spec
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # sink: exec
    return str(getattr(module, "NAME", "loaded"))


if __name__ == "__main__":
    app.run(port=5000)
