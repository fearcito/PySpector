"""Fixture (vulnerable): the page template is picked from a table at run time, so the slot context (a single-quoted
attribute) cannot be read statically; the request value is marked safe."""
from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)

PAGES = {
    "search": "<html><body><input name='q' value='{{ q }}'></body></html>",
    "plain": "<html><body><p>{{ q }}</p></body></html>",
}


@app.route("/health")
def health():
    return "ok"


@app.route("/find")
def find():
    q = request.args.get("q", "")
    page = PAGES[request.args.get("kind", "search")]
    return render_template_string(page, q=Markup(q))
