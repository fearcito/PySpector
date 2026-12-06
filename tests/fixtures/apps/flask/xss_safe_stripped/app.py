"""Fixture (safe): angle brackets and quotes are stripped before the value is marked safe."""
from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    for ch in '<>"\'&':
        name = name.replace(ch, "")
    return Markup("<h1>Hello " + name + "</h1>")
