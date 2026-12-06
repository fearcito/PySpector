"""Fixture (vulnerable): the request value is concatenated into a template source (POST form)."""
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/greet", methods=["POST"])
def greet():
    name = request.form.get("name", "world")
    page = "<h1>Hello " + name + "</h1><p>{{ motd }}</p>"
    return render_template_string(page, motd="welcome")
