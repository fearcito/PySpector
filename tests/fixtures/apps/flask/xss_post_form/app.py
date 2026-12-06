"""Fixture (vulnerable): a POSTed form field is marked safe and reflected in the response page."""
from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/feedback", methods=["POST"])
def feedback():
    msg = request.form.get("msg", "")
    return render_template_string("<html><body><p class=note>Thanks: {{ msg }}</p></body></html>", msg=Markup(msg))
