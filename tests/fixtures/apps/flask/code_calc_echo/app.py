"""Fixture (negative control must fail): the page always multiplies any "A*B" it finds in the input with a regex
(a calculator), in addition to eval().  The product therefore appears for a payload AND for its inert control, so a
product in the response proves nothing and the finding must not be reported as verified."""
import re

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    quick = "; ".join(str(int(a) * int(b)) for a, b in re.findall(r"(\d+)\*(\d+)", expr))
    result = eval(expr)
    return "quick: %s result: %s" % (quick, result)
