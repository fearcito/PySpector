"""Fixture (vulnerable, fixable): a document reader that joins request values onto a constant directory.

``/read`` opens ``os.path.join(BASE, name)`` (an absolute value replaces BASE, ``../`` climbs out of it);
``/page`` reads ``ROOT / name`` with ``Path.read_text``.  The canonical-root-confinement operator can fix both:
the base directories are module constants.
"""
import os
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")
ROOT = Path(__file__).resolve().parent / "files"


@app.route("/health")
def health():
    return "healthy"


@app.route("/read")
def read_document():
    name = request.args.get("name", "readme.txt")
    with open(os.path.join(BASE, name)) as handle:  # sink: join
        return handle.read()


@app.route("/page")
def page():
    name = request.args.get("name", "intro.txt")
    return (ROOT / name).read_text()  # sink: pathlib


if __name__ == "__main__":
    app.run(port=5000)
