"""Fixture (vulnerable): the request value is spliced into Markup, which bypasses Jinja2's autoescape."""
from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    greeting = Markup("Hello <b>" + name + "</b>")
    return render_template_string("<p>{{ greeting }}</p>", greeting=greeting)
