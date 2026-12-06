"""Fixture (SAFE): the value is logged through ``%r`` so line breaks become the two characters backslash-n."""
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
    logging.info("login attempt for user %r", user)  # SINK-REPR
    return "ok"
