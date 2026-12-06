"""Fixture (SAFE): CR and LF are replaced before the value reaches the log record."""
import logging

from flask import Flask, request

logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "").replace("\r", " ").replace("\n", " ")
    logging.info("login attempt for user %s", user)  # SINK-SANITIZED
    return "ok"
