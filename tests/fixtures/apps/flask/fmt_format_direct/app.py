"""Fixture (vulnerable): the format string comes from the request and is applied to an application object."""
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
    template = request.args.get("template", "Welcome {user.name}")
    user = User("alice")
    return template.format(user=user)
