"""Fixture (NEGATIVES for false verification): the forged text shows up in the process output, but not through the planned log call.

* ``/print``    - the handler print()s the raw value to stdout; the planned logging call only gets a constant
* ``/reflect``  - the value is only reflected in the HTTP response; the log record is constant
* ``/json``     - the value is JSON-encoded (line breaks escaped) before it is logged
* ``/secret``   - the vulnerable log call only runs with a secret admin token the verifier cannot know
"""
import json
import logging
import os

from flask import Flask, request

logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")

ADMIN_TOKEN = os.environ.get("APP_ADMIN_TOKEN")
app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/print", methods=["POST"])
def show():
    user = request.form.get("user", "")
    print("debug: user=" + user, flush=True)
    logging.info("login attempt for user %s", "constant")  # SINK-PRINT
    return "ok"


@app.route("/reflect", methods=["POST"])
def reflect():
    user = request.form.get("user", "")
    logging.info("login attempt for user %s", "constant")  # SINK-REFLECT
    return "hello " + user


@app.route("/json", methods=["POST"])
def encoded():
    user = request.form.get("user", "")
    logging.info("login attempt %s", json.dumps({"user": user}))  # SINK-JSON
    return "ok"


@app.route("/secret", methods=["POST"])
def secret():
    user = request.form.get("user", "")
    if ADMIN_TOKEN and request.headers.get("X-Admin") == ADMIN_TOKEN:
        logging.info("admin login for user %s", user)  # SINK-SECRET
    return "ok"
