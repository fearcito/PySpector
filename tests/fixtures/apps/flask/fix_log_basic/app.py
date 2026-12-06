"""Fixture (fix operators): request values are written into log records without neutralising CR/LF.

Shapes: ``logging.info("... %s", user)`` (a %-argument, ``/login``), ``logging.warning("..." + q)`` (concatenated
message, ``/search``) and a named logger with an f-string (``/note``).
"""
import logging

from flask import Flask, request

logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")
audit = logging.getLogger("audit")

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "")
    logging.info("login attempt for user %s", user)  # SINK-PERCENT
    return "ok"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    logging.warning("search query: " + q)  # SINK-CONCAT
    return "searched"


@app.route("/note")
def note():
    actor = request.args.get("actor", "")
    audit.error(f"note written by {actor}")  # SINK-FSTRING
    return "noted"
