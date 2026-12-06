"""Fixture: arbitrary file DELETE and directory CREATE (file-operation family).

``/delete`` unlinks ``TRASH / name`` (``Path.unlink``); ``/mkdir`` creates ``os.path.join(DATA, name)`` with
``os.makedirs``.  Neither confines the resulting path.
"""
import os
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

TRASH = Path(__file__).resolve().parent / "trash"
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


@app.route("/health")
def health():
    return "healthy"


@app.route("/delete")
def delete():
    name = request.args.get("name", "old.txt")
    (TRASH / name).unlink()  # sink: delete
    return "deleted"


@app.route("/mkdir")
def make_directory():
    name = request.args.get("name", "reports")
    os.makedirs(os.path.join(DATA, name), exist_ok=True)  # sink: mkdir
    return "created"


if __name__ == "__main__":
    app.run(port=5000)
