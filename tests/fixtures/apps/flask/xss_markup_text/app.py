"""Fixture (vulnerable): the request value is marked safe and returned inside an HTML text node."""
from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    return Markup("<h1>Hello " + name + "</h1>")
