"""Fixture (vulnerable): an integer parameter parsed with int(eval(...))."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/double")
def double():
    n = int(eval(request.args["n"]))
    return "double: %d" % (n * 2)
