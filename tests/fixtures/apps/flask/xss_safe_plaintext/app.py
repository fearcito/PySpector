"""Fixture (safe): the value is marked safe but the response is served as text/plain (never rendered as HTML)."""
from flask import Flask, Response, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/echo")
def echo():
    text = request.args.get("text", "")
    return Response(Markup("echo: " + text), mimetype="text/plain")
