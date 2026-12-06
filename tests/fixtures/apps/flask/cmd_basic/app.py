"""Fixture: the simplest vulnerable Flask app (command injection through a query parameter)."""
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/")
def index():
    return "ok"


@app.route("/health")
def health():
    return "healthy"


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    os.system("ping -c 1 " + host)
    return "pinged"


if __name__ == "__main__":
    app.run(port=5000, debug=True)
