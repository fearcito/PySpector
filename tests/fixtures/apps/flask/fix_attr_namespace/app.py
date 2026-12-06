"""Fixture (vulnerable, NOT fixable): the namespace is made of request data and nothing visible lists the
attributes the page may show, so the allowlist operator must refuse."""
from types import SimpleNamespace

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/lookup")
def lookup():
    ns = SimpleNamespace(**{k: v for k, v in request.args.items()})
    field = request.args.get("field", "title")
    return "value: %s" % getattr(ns, field, "n/a")  # sink
