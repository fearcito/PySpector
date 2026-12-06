"""Fixture (vulnerable): the attribute to read is chosen by the request, over a namespace built from the request."""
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
    return "value: %s" % getattr(ns, field, "n/a")
