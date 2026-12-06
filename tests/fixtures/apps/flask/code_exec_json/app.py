"""Fixture (vulnerable): a "formula" endpoint that exec()s a JSON field; nothing of the result is returned."""
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/api/formula", methods=["POST"])
def formula():
    data = request.get_json(force=True)
    code = data["code"]
    scope = {}
    exec(code, scope)
    return jsonify(ok=True, keys=len(scope))
