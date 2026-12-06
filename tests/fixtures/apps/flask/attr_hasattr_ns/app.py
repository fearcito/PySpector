"""Fixture (vulnerable): hasattr() with a request-chosen attribute name over a namespace built from the request."""
from types import SimpleNamespace

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/has")
def has():
    ns = SimpleNamespace(**{k: v for k, v in request.args.items()})
    field = request.args.get("field", "title")
    return "present: %s" % hasattr(ns, field)
