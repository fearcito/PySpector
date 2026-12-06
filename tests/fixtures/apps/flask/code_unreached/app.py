"""Fixture (safe): the eval() of the request value is behind a feature flag that is off, and the fallback page
echoes the request value (an error page that reflects the payload, status 500)."""
from flask import Flask, request

app = Flask(__name__)
app.config["ENABLE_EVAL"] = False


@app.route("/health")
def health():
    return "ok"


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    if app.config.get("ENABLE_EVAL"):
        return "result: %s" % eval(expr)
    return "evaluation disabled; could not evaluate %s" % expr, 500
