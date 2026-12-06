"""Fixture (vulnerable): the whole redirect target comes from the ``next`` query parameter (default ``/``)."""
from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/home")
def home():
    return "home"


@app.route("/go")
def go():
    target = request.args.get("next", "/")
    return redirect(target)


if __name__ == "__main__":
    app.run(port=5000)
