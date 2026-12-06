"""Report banners built with str.format."""
from flask import Flask, request

app = Flask(__name__)

PAGE = "<html><h1>{title}</h1><div>@@BODY@@</div></html>"


class Site:
    title = "Café reports"
    owner = "root"


@app.route("/health")
def health():
    return "ok"


@app.route("/banner")
def banner():
    template = request.args.get("template", "Welcome {name}")
    return template.format(name="alice", site="main")


@app.route("/page", methods=["POST"])
def page():
    body = request.form.get("body", "nothing")
    html = PAGE.replace("@@BODY@@", body)
    return html.format(title=Site.title)


@app.route("/note")
def note():
    msg = request.args.get("msg", "hi")
    return ("Note for {owner}: " + msg).format(owner=Site.owner)


@app.route("/local")
def local():
    msg = request.args.get("msg", "hi")
    tpl = "Local {owner}: " + msg
    return tpl.format(owner=Site.owner)


@app.route("/own")
def own():
    template = request.args.get("t", "Owner is {site.owner}")
    return template.format(site=Site())


@app.route("/table")
def table():
    return request.args.get("t", "").translate(str.maketrans("ab", "cd"))


@app.route("/constant")
def constant():
    return "Hello {name}".format(name=request.args.get("n", "x"))
