"""Fixture (vulnerable): the request value is substituted into a page template with str.replace() and the
resulting text is then used as a format string (second-order format injection)."""
from flask import Flask, request

app = Flask(__name__)

PAGE = "<html><body><h1>{title}</h1><div>@@BODY@@</div></body></html>"


class Site:
    title = "My site"


@app.route("/health")
def health():
    return "ok"


@app.route("/page", methods=["POST"])
def page():
    body = request.form.get("body", "nothing here")
    html = PAGE.replace("@@BODY@@", body)
    return html.format(title=Site.title, site=Site())
