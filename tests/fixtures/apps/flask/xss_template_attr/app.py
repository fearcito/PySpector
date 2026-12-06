"""Fixture (vulnerable): the request value is marked safe and rendered inside a double-quoted attribute."""
from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)

PAGE = '<html><body><form action="/search"><input name="q" value="{{ q }}"></form></body></html>'


@app.route("/health")
def health():
    return "ok"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return render_template_string(PAGE, q=Markup(q))
