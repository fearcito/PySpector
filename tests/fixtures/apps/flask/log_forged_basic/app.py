"""Fixture: log injection - request values are written into log records (stderr stream) without neutralising CR/LF.

Vulnerable shapes: ``logging.info("... %s", user)`` (%-argument, ``/login``) and ``logging.warning("..." + q)``
(concatenated message, ``/search``).
"""
import logging

from flask import Flask, request

logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")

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
