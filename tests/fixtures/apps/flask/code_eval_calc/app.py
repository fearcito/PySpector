"""Fixture (vulnerable): a calculator that evaluates the query parameter with eval() and returns the result."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    result = eval(expr)
    return "result: %s" % result
