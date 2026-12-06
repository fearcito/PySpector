"""A small shop front: several ways the page templates are (mis)built."""
from flask import Flask, render_template_string, request
from jinja2 import Template

app = Flask(__name__)

FOOTER = "<footer>Café ☕ Shop</footer>"


@app.route("/health")
def health():
    return "ok"


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello " + name + "</h1>{{ motd }}" + FOOTER, motd="welcome")


@app.route("/search")
def search():
    query = request.args.get("q", "")
    page = f"<h2>Results for {query}</h2><ul>{{% for p in products %}}<li>{{{{ p }}}}</li>{{% endfor %}}</ul>"
    return render_template_string(page, products=["tea", "coffee"])


@app.route("/receipt")
def receipt():
    who = request.form.get("who", "guest")
    return Template("<p>Receipt for " + who + "</p>").render(shop="main")


@app.route("/raw")
def raw():
    return render_template_string(request.args.get("tpl", "hello"))


@app.route("/admin")
def admin():
    role = request.args.get("role", "user")
    return render_template_string("{% if " + role + " %}<b>admin</b>{% endif %}")


@app.route("/stored")
def stored():
    who = request.args.get("who", "guest")
    tpl = Template("<p>" + who + "</p>")
    return tpl.render()
