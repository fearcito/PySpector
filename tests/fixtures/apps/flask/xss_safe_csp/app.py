"""Fixture (safe): the value is marked safe and reflected unescaped, but a strict CSP forbids inline script."""
from flask import Flask, make_response, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    resp = make_response(Markup("<html><body><h1>Hello " + name + "</h1></body></html>"))
    resp.headers["Content-Security-Policy"] = "default-src 'none'; script-src 'self'"
    return resp
