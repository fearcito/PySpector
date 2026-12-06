"""Fixture (vulnerable): a developer helper decorates the request value before it is marked safe."""
from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)


def decorate(text):
    return text.strip()


@app.route("/health")
def health():
    return "ok"


@app.route("/tag")
def tag():
    name = request.args.get("name", "world")
    tagged = Markup("<b>" + decorate(name) + "</b>")
    return render_template_string("<p>{{ tagged }}</p>", tagged=tagged)
