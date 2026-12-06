"""Fixture (vulnerable): the format string comes from the request and is applied to application values."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/banner")
def banner():
    template = request.args.get("template", "Welcome {name}")
    return template.format(name="alice")
