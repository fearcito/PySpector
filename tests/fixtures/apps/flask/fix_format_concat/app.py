"""Fixture (vulnerable): a request value is concatenated into a format string that is then formatted."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/note")
def note():
    msg = request.args.get("msg", "hello")
    return ("Note for {owner}: " + msg).format(owner="alice")
