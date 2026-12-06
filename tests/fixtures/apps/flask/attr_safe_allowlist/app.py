"""Fixture (safe): the attribute name is checked against an allowlist before setattr()."""
from flask import Flask, abort, jsonify, request

app = Flask(__name__)
ALLOWED = {"nickname", "bio"}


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
    if field not in ALLOWED:
        abort(400)
    setattr(profile, field, value)
    return jsonify(ok=True)
