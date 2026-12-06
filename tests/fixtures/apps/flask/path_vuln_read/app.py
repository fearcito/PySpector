"""Fixture: path traversal through open() - a document reader that joins a query value onto its root.

Four vulnerable shapes: ``os.path.join(BASE, name)`` (an absolute value replaces the root), string
concatenation with a fixed suffix (``BASE + "/" + name + ".txt"``: needs ``../`` hops and a ``.txt`` file), a
single-pass ``../`` filter (``/filtered``) and a recursive filter followed by an extra decode (``/decoded``).
"""
import os
from urllib.parse import unquote

from flask import Flask, request

app = Flask(__name__)

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


@app.route("/health")
def health():
    return "healthy"


@app.route("/read")
def read_document():
    name = request.args.get("name", "readme.txt")
    with open(os.path.join(BASE, name)) as handle:  # sink: join
        return handle.read()


@app.route("/note")
def read_note():
    title = request.args.get("title", "readme")
    with open(BASE + "/" + title + ".txt") as handle:  # sink: concat
        return handle.read()


@app.route("/filtered")
def read_filtered():
    """A naive single-pass ``../`` filter: ``....//`` survives it."""
    name = request.args.get("name", "readme.txt").replace("../", "")
    with open(BASE + "/" + name) as handle:  # sink: filtered
        return handle.read()


@app.route("/decoded")
def read_decoded():
    """A recursive ``../`` filter followed by an extra percent-decode: only ``..%2f`` gets through."""
    name = request.args.get("name", "readme.txt")
    while "../" in name:
        name = name.replace("../", "")
    name = unquote(name)
    with open(BASE + "/" + name) as handle:  # sink: decoded
        return handle.read()


if __name__ == "__main__":
    app.run(port=5000)
