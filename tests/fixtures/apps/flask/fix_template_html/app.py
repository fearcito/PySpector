"""Fixture (vulnerable): a profile card whose bio is meant to carry basic HTML, spliced into the template source."""
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/card")
def card():
    bio = request.args.get("bio", "nothing yet")
    return render_template_string(f"<div class='card'>{bio}</div><small>{{{{ footer }}}}</small>", footer="member")
