"""Fixture: safe variants - canonical confinement (realpath + commonpath), an allow-list, and
``send_from_directory`` (werkzeug's ``safe_join``).  None of these may be reported as verified."""
import os

from flask import Flask, abort, request, send_from_directory

app = Flask(__name__)

BASE = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "files"))
ALLOWED = {"readme.txt", "faq.txt"}


@app.route("/health")
def health():
    return "healthy"


@app.route("/read")
def read_document():
    name = request.args.get("name", "readme.txt")
    target = os.path.realpath(os.path.join(BASE, name))
    if os.path.commonpath([BASE, target]) != BASE:
        abort(403)
    with open(target) as handle:  # sink: realpath
        return handle.read()


@app.route("/listed")
def listed():
    name = request.args.get("name", "readme.txt")
    if name not in ALLOWED:
        abort(404)
    with open(os.path.join(BASE, name)) as handle:  # sink: allow-list
        return handle.read()


@app.route("/serve")
def serve():
    name = request.args.get("name", "readme.txt")
    return send_from_directory(BASE, name)


if __name__ == "__main__":
    app.run(port=5000)
