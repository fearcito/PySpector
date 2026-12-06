"""Fixture (false-verification trap): the marked-safe branch is disabled, but the error page echoes the raw
value without escaping.  Script runs in a browser (through the error page) - NOT through the planned sink."""
from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)

RENDER_ENABLED = False


@app.route("/health")
def health():
    return "ok"


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    if not RENDER_ENABLED:
        return "<html><body><p>Bad request: " + name + "</p></body></html>", 400
    return Markup("<h1>Hello " + name + "</h1>")
