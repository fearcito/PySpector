"""Fixture (vulnerable, but with a legitimate use the fix must not break): documents live in ``docs/`` and the
project deliberately lets callers reach the sibling ``shared/`` directory with ``../shared/<file>`` (its own
checks do).  Confining reads to ``docs/`` blocks the exploit AND that legitimate use: the fix is ``regressed``.
"""
import os

from flask import Flask, request

app = Flask(__name__)

DOCS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs")


def load_document(name):
    with open(os.path.join(DOCS, name)) as handle:  # sink
        return handle.read()


@app.route("/health")
def health():
    return "healthy"


@app.route("/read")
def read_document():
    return load_document(request.args.get("name", "readme.txt"))


if __name__ == "__main__":
    app.run(port=5000)
