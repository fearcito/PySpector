"""Fixture (vulnerable, NOT fixable): the directory is itself chosen by the request, so no trustworthy base
directory exists and the confinement operator must refuse (the vulnerability stays reported)."""
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/read")
def read_document():
    root = request.args.get("root", ".")
    name = request.args.get("name", "readme.txt")
    with open(os.path.join(root, name)) as handle:  # sink
        return handle.read()


if __name__ == "__main__":
    app.run(port=5000)
