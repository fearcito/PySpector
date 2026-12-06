"""Fixture (vulnerable): request-supplied format string; the project's own checks use attribute fields."""
from flask import Flask, request

app = Flask(__name__)


class User:
    name = "alice"


@app.route("/health")
def health():
    return "ok"


@app.route("/badge")
def badge():
    template = request.args.get("template", "Welcome")
    return template.format(user=User())
