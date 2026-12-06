"""Fixture (vulnerable): the greeting page is built by concatenating the request value into the template source."""
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    page = "<h1>Hello " + name + "</h1><p>{{ motd }}</p>"
    return render_template_string(page, motd="welcome")
