"""Fixture (vulnerable, fixable): mass assignment - the attribute name of the process-wide profile object comes
from the request.  The class declares its data attributes, which the dynamic-attribute-allowlist operator
turns into the allowlist (privilege-looking ``is_admin`` is deliberately left out)."""
from flask import Flask, jsonify, request

app = Flask(__name__)


class Profile:
    def __init__(self):
        self.nickname = "guest"
        self.bio = ""
        self.is_admin = False


profile = Profile()


@app.route("/health")
def health():
    return "ok"


@app.route("/profile")
def show():
    return jsonify(vars(profile))


@app.route("/profile/update", methods=["POST"])
def update():
    field = request.form.get("field", "nickname")
    value = request.form.get("value", "x")
    setattr(profile, field, value)  # sink
    return jsonify(ok=True)
