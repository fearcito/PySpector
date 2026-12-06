"""Fixture (vulnerable): a bio that is meant to carry basic HTML is marked safe as a whole."""
from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/bio")
def bio():
    text = Markup(request.args.get("bio", "nothing yet"))
    return render_template_string("<section>{{ text }}</section>", text=text)
