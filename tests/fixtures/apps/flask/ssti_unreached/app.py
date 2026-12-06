"""Fixture (safe): the template sink is behind a feature flag that is off; the value is reflected as plain text
(an error page that echoes the payload, including template syntax and arithmetic)."""
from flask import Flask, render_template_string, request

app = Flask(__name__)
app.config["ALLOW_USER_TEMPLATES"] = False


@app.route("/health")
def health():
    return "ok"


@app.route("/render")
def render():
    tpl = request.args.get("tpl", "hello")
    if app.config.get("ALLOW_USER_TEMPLATES"):
        return render_template_string(tpl)
    return "template not rendered: " + tpl, 500
