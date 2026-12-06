"""Fixture (safe): setattr() on a throw-away per-request object; the handler echoes the chosen name as a JSON key
(2xx) but nothing persists in application state (echo is not an effect)."""
from flask import Flask, jsonify, request

app = Flask(__name__)


class Draft:
    pass


@app.route("/health")
def health():
    return "ok"


@app.route("/profile")
def show():
    return jsonify(nickname="guest")


@app.route("/draft", methods=["POST"])
def draft():
    field = request.form.get("field", "nickname")
    value = request.form.get("value", "x")
    obj = Draft()
    setattr(obj, field, value)
    return jsonify({field: value, "ok": True})
