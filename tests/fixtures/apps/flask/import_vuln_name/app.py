"""Fixture: importing an attacker-chosen module NAME (dynamic-import family).

``/mod``    ``importlib.import_module(name)``;   ``/legacy``  ``__import__(name)`` (answers 200 even when the
import fails: the handler swallows ImportError).
"""
import importlib

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/mod")
def mod():
    name = request.args.get("name", "json")
    module = importlib.import_module(name)  # sink: import_module
    return "imported %s" % module.__name__


@app.route("/legacy")
def legacy():
    name = request.args.get("name", "json")
    try:
        __import__(name)  # sink: dunder
    except ImportError:
        return "unavailable"
    return "imported"


if __name__ == "__main__":
    app.run(port=5000)
