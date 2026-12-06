"""Fixture (vulnerable, fixable): the attribute to read is chosen by the request over a namespace that also
carries request data.  ``ALLOWED_FIELDS`` is the visible list of fields the page is meant to show."""
from types import SimpleNamespace

from flask import Flask, request

app = Flask(__name__)

ALLOWED_FIELDS = ("title", "author")


@app.route("/health")
def health():
    return "ok"


@app.route("/lookup")
def lookup():
    ns = SimpleNamespace(**{k: v for k, v in request.args.items()})
    field = request.args.get("field", "title")
    return "value: %s" % getattr(ns, field, "n/a")  # sink
