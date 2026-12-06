"""Fixture (safe): template delimiters are stripped from the value before it is concatenated into the source."""
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    name = name.replace("{", "").replace("}", "")
    return render_template_string("<h1>Hello " + name + "</h1>")
