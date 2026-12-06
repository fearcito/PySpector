"""Fixture (safe): the format call is behind a feature flag that is off; the fallback page echoes the request
value (an error page that reflects the payload, status 500)."""
from flask import Flask, request

app = Flask(__name__)
app.config["USER_TEMPLATES"] = False


class User:
    def __init__(self, name):
        self.name = name


@app.route("/health")
def health():
    return "ok"


@app.route("/banner")
def banner():
    template = request.args.get("template", "Welcome")
    if app.config.get("USER_TEMPLATES"):
        return template.format(user=User("alice"))
    return "templates disabled: " + template, 500
