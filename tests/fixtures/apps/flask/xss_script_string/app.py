"""Fixture (vulnerable): the request value is marked safe and rendered inside a JavaScript string literal."""
from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)

PAGE = """<html><body>
<script>
var user = "{{ user }}";
document.title = user;
</script>
</body></html>"""


@app.route("/health")
def health():
    return "ok"


@app.route("/dash")
def dash():
    user = request.args.get("user", "guest")
    return render_template_string(PAGE, user=Markup(user))
