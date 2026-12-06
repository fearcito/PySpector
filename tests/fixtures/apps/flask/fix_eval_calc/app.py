"""Fixture (vulnerable): a calculator - its documented fallback "1+1" is an expression, so no data parser fits."""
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
