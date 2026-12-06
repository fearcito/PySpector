"""Fixture (safe): the format string must match a strict allowlist without braces."""
import re

from flask import Flask, abort, request

app = Flask(__name__)
PLAIN = re.compile(r"^[A-Za-z0-9 ,.!_-]{0,60}$")


class User:
    def __init__(self, name):
        self.name = name


@app.route("/health")
def health():
    return "ok"


@app.route("/banner")
def banner():
    template = request.args.get("template", "Welcome")
    if not PLAIN.match(template):
        abort(400)
    user = User("alice")
    return template.format(user=user)
