"""Fixture: log injection into an audit LOG FILE (no console handler): f-string message, ``logging.error``."""
import logging
import os

from flask import Flask, request

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit.log")
logging.basicConfig(filename="audit.log", level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/audit")
def audit():
    actor = request.args.get("actor", "")
    logging.error(f"audit event by {actor}")  # SINK-FSTRING-FILE
    return "recorded"
