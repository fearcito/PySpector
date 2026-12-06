"""Fixture (vulnerable): looks like literal parsing (fallback "2") but the project's own checks use expressions."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/value")
def value():
    n = eval(request.args.get("n", "2"))
    return "value: %s" % (n,)
