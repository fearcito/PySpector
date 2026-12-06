"""Fixture (safe): braces of the request value are doubled before it is used as a format string."""
from flask import Flask, request

app = Flask(__name__)


class User:
    def __init__(self, name):
        self.name = name


@app.route("/health")
def health():
    return "ok"


@app.route("/banner")
def banner():
    template = request.args.get("template", "Welcome")
    safe = template.replace("{", "{{").replace("}", "}}")
    user = User("alice")
    return (safe + " {user.name}").format(user=user)
