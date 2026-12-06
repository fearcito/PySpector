"""Fixture (vulnerable): the request value is marked safe and rendered by a template file inside a text node."""
from flask import Flask, render_template, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/note")
def note():
    body = request.args.get("body", "")
    return render_template("note.html", body=Markup(body), title="Note")
