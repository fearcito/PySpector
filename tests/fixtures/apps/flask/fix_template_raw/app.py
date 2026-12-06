"""Fixture (vulnerable): the whole template string comes from the request (no constant template to keep)."""
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/render")
def render():
    tpl = request.args.get("tpl", "hello")
    return render_template_string(tpl)
