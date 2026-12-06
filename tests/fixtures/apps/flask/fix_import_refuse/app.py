"""Fixture (vulnerable, NOT fixable): any module name is accepted and no registry of modules is visible, so the
contract is unknown and the import-allowlist operator must refuse."""
import importlib

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/mod")
def mod():
    name = request.args.get("name", "json")
    module = importlib.import_module(name)  # sink
    return "imported %s" % module.__name__


if __name__ == "__main__":
    app.run(port=5000)
