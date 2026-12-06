"""Fixture (safe): eval() only after the expression passed a strict digits-and-operators allowlist."""
import re

from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED = re.compile(r"^[0-9+\-*/ ()]{1,40}$")


@app.route("/health")
def health():
    return "ok"


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    if not ALLOWED.match(expr):
        abort(400)
    result = eval(expr)
    return "result: %s" % result
