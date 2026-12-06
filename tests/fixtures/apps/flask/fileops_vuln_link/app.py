"""Fixture: symlink creation with an attacker-chosen target (``/current``) or link name (``/alias``)."""
import os

from flask import Flask, request

app = Flask(__name__)

BASE = os.path.dirname(os.path.abspath(__file__))
LINKS = os.path.join(BASE, "links")


@app.route("/health")
def health():
    return "healthy"


@app.route("/current")
def current():
    target = request.args.get("target", os.path.join(BASE, "files", "readme.txt"))
    link = os.path.join(LINKS, "current")
    if os.path.lexists(link):
        os.remove(link)
    os.symlink(target, link)  # sink: target
    return "linked"


@app.route("/alias")
def alias():
    name = request.args.get("name", "readme")
    os.symlink(os.path.join(BASE, "files", "readme.txt"), os.path.join(LINKS, name))  # sink: name
    return "linked"


if __name__ == "__main__":
    app.run(port=5000)
