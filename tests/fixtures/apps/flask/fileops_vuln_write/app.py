"""Fixture: arbitrary file WRITE (file-operation family).

``/save``   writes ``UPLOADS / name`` with ``Path.write_text`` (an absolute value replaces UPLOADS);
``/append`` appends to ``os.path.join(LOGS, name + ".log")`` with ``open(..., "a")`` (a literal suffix).
"""
import os
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

HERE = Path(__file__).resolve().parent
UPLOADS = HERE / "uploads"
LOGS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")


@app.route("/health")
def health():
    return "healthy"


@app.route("/save")
def save():
    name = request.args.get("name", "note.txt")
    (UPLOADS / name).write_text(request.args.get("data", "hello"))  # sink: save
    return "saved"


@app.route("/append")
def append():
    name = request.args.get("name", "app")
    with open(os.path.join(LOGS, name + ".log"), "a") as handle:  # sink: append
        handle.write("entry\n")
    return "appended"


if __name__ == "__main__":
    app.run(port=5000)
