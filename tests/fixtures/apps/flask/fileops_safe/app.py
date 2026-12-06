"""Fixture: safe variants of the file-operation sinks and false-verification traps.

``/save``    secure_filename + fixed directory;   ``/delete``  allow-list;   ``/mkdir``  canonical confinement;
``/echo``    500 page that echoes the name (its write has a constant path);
``/hidden``  writes only when the PYSPECTOR_FIXTURE_DEBUG environment flag is set (never in a sandbox).
"""
import os
from pathlib import Path

from flask import Flask, abort, request
from werkzeug.utils import secure_filename

app = Flask(__name__)

HERE = Path(__file__).resolve().parent
UPLOADS = HERE / "uploads"
TRASH = HERE / "trash"
DATA = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
REMOVABLE = {"old.txt", "stale.txt"}


@app.route("/health")
def health():
    return "healthy"


@app.route("/save")
def save():
    name = secure_filename(request.args.get("name", "note.txt")) or "note.txt"
    (UPLOADS / name).write_text(request.args.get("data", "hello"))  # sink: secure
    return "saved"


@app.route("/delete")
def delete():
    name = request.args.get("name", "old.txt")
    if name not in REMOVABLE:
        abort(404)
    target = TRASH / name
    if target.exists():
        target.unlink()  # sink: allow-list
    return "deleted"


@app.route("/mkdir")
def make_directory():
    name = request.args.get("name", "reports")
    target = os.path.realpath(os.path.join(DATA, name))
    if os.path.commonpath([DATA, target]) != DATA:
        abort(403)
    os.makedirs(target, exist_ok=True)  # sink: confined
    return "created"


@app.route("/echo")
def echo():
    name = request.args.get("name", "note.txt")
    (UPLOADS / "last-error.txt").write_text("failed")  # sink: constant
    return "cannot write %s" % name, 500


@app.route("/hidden")
def hidden():
    name = request.args.get("name", "note.txt")
    if os.environ.get("PYSPECTOR_FIXTURE_DEBUG") == "1":
        (UPLOADS / name).write_text("debug")  # sink: hidden
    return "ok"


if __name__ == "__main__":
    app.run(port=5000)
