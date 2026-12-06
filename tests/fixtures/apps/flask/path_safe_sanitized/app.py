"""Fixture: false-verification traps for path traversal.

* ``/base``     strips directories with ``os.path.basename`` (the sink still carries the payload text);
* ``/broken``   always fails with a 500 that echoes the requested name (its open() has a constant path);
* ``/unreached`` only opens the file when the PYSPECTOR_FIXTURE_DEBUG flag is set (never in a sandbox);
* ``/exists``   only *checks* the path with ``os.path.exists`` (no read of the target).
"""
import os

from flask import Flask, request

app = Flask(__name__)

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


@app.route("/health")
def health():
    return "healthy"


@app.route("/base")
def base_only():
    name = os.path.basename(request.args.get("name", "readme.txt"))
    try:
        with open(os.path.join(BASE, name)) as handle:  # sink: basename
            return handle.read()
    except OSError:
        return "not found", 404


@app.route("/broken")
def broken():
    name = request.args.get("name", "readme.txt")
    with open(os.path.join(BASE, "readme.txt")) as handle:  # sink: constant
        handle.read()
    return "cannot open %s" % name, 500


@app.route("/unreached")
def unreached():
    name = request.args.get("name", "readme.txt")
    if os.environ.get("PYSPECTOR_FIXTURE_DEBUG") == "1":
        with open(os.path.join(BASE, name)) as handle:  # sink: unreached
            return handle.read()
    return "disabled"


@app.route("/exists")
def exists():
    name = request.args.get("name", "readme.txt")
    return "yes" if os.path.exists(os.path.join(BASE, name)) else "no"


if __name__ == "__main__":
    app.run(port=5000)
