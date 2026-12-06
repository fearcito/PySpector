"""Fixture (vulnerable): a data endpoint that evaluates the request value with eval(); its documented fallback is a
plain literal."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/value")
def value():
    n = eval(request.args.get("n", "2"))
    return "value: %s" % (n,)
