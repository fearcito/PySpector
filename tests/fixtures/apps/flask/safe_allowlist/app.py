"""Fixture (negative): value restricted to an allowlist before reaching the shell."""
import os

from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED = {"localhost", "127.0.0.1"}


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    if host not in ALLOWED:
        abort(400)
    os.system("ping -c 1 " + host)
    return "pinged"
