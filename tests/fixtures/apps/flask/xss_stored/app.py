"""Fixture (vulnerable, stored): a comment is marked safe when it is stored and listed later on another route."""
from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)

COMMENTS = []

LISTING = "<html><body><h1>Comments</h1><ul>{% for c in comments %}<li>{{ c }}</li>{% endfor %}</ul></body></html>"


@app.route("/health")
def health():
    return "ok"


@app.route("/comments", methods=["POST"])
def add_comment():
    body = request.form.get("body", "")
    safe = Markup(body)
    COMMENTS.append(safe)
    return "stored", 201


@app.route("/comments", methods=["GET"])
def list_comments():
    return render_template_string(LISTING, comments=COMMENTS)
