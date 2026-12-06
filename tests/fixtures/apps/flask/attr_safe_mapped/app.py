"""Fixture (safe): the request value is only used as a key into a fixed mapping; unknown keys fall back."""
from types import SimpleNamespace

from flask import Flask, request

app = Flask(__name__)
FIELDS = {"title": "title", "author": "author"}


@app.route("/health")
def health():
    return "ok"


@app.route("/lookup")
def lookup():
    ns = SimpleNamespace(**{k: v for k, v in request.args.items()})
    field = FIELDS.get(request.args.get("field", ""), "title")
    return "value: %s" % getattr(ns, field, "n/a")
