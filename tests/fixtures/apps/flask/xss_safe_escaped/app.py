"""Fixture (safe): the value is entity-encoded before it is marked safe (hand-rolled escaping)."""
from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    for raw, entity in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ('"', "&quot;"), ("'", "&#39;")):
        name = name.replace(raw, entity)
    return Markup("<h1>Hello " + name + "</h1>")
