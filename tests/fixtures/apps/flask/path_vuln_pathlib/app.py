"""Fixture: arbitrary file read through pathlib (``Path.read_text``) and ``send_file``.

``/page`` reads ``ROOT / name`` (an absolute value replaces ROOT); ``/download`` hands a joined path to
``send_file`` (no containment check); ``/quiet`` reads the file but only answers "ok".
"""
import os
from pathlib import Path

from flask import Flask, request, send_file

app = Flask(__name__)

ROOT = Path(__file__).resolve().parent / "files"


@app.route("/health")
def health():
    return "healthy"


@app.route("/page")
def page():
    name = request.args.get("name", "intro.txt")
    return (ROOT / name).read_text()  # sink: pathlib


@app.route("/download")
def download():
    doc = request.args.get("doc", "intro.txt")
    return send_file(os.path.join(str(ROOT), doc))  # sink: send_file


@app.route("/quiet")
def quiet():
    name = request.args.get("name", "intro.txt")
    with open(os.path.join(str(ROOT), name), "rb") as handle:  # sink: quiet
        handle.read()
    return "ok"


if __name__ == "__main__":
    app.run(port=5000)
