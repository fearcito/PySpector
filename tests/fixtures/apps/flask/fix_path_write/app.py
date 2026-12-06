"""Fixture (vulnerable, fixable): an upload endpoint that writes ``UPLOADS / name`` (arbitrary file write).

``Path.write_text`` on ``UPLOADS / name``: an absolute value replaces UPLOADS and ``../`` climbs out of it.
"""
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

HERE = Path(__file__).resolve().parent
UPLOADS = HERE / "uploads"


@app.route("/health")
def health():
    return "healthy"


@app.route("/save")
def save():
    name = request.args.get("name", "note.txt")
    (UPLOADS / name).write_text(request.args.get("data", "hello"))  # sink: save
    return "saved"


if __name__ == "__main__":
    app.run(port=5000)
