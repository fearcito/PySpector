"""Flask regression fixture for the Rust core (NOT importable app code; scanned as text/AST only).

Every handler isolates one sink family of ARCHITECTURE 5.5 so the expected (rule_id, line) set is
easy to audit.  Keep one dangerous statement per handler and do not reflow this file: the regression
test pins line numbers.
"""
import logging
import os
import pickle
import sqlite3
import subprocess
import urllib.request

import requests
import yaml
from flask import Blueprint, Flask, redirect, render_template_string, request
from flask.views import MethodView
from markupsafe import Markup

app = Flask(__name__)
bp = Blueprint("api", __name__, url_prefix="/api")
admin_bp = Blueprint("admin", __name__)
logger = logging.getLogger(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/run", methods=["POST"])
def run_cmd():
    cmd = request.form.get("cmd")
    subprocess.run(cmd, shell=True)
    return "done"


@app.get("/calc")
def calc():
    expr = request.args.get("expr")
    return str(eval(expr))


@app.post("/exec")
def run_code():
    code = request.form.get("code")
    exec(code)
    return "ran"


@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/load", methods=["POST"])
def load_blob():
    blob = request.form.get("blob")
    return str(pickle.loads(blob))


@app.route("/yaml", methods=["POST"])
def load_yaml():
    text = request.form.get("doc")
    return str(yaml.load(text))


@app.route("/users")
def users():
    name = request.args.get("name")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return str(cur.fetchall())


@app.route("/download")
def download():
    path = request.args.get("path")
    with open(path) as handle:
        return handle.read()


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    return requests.get(url).text


@app.route("/open-url")
def open_url():
    target = request.args.get("target")
    return urllib.request.urlopen(target).read()


@app.route("/go")
def go():
    nxt = request.args.get("next")
    return redirect(nxt)


@app.route("/badge")
def badge():
    label = request.args.get("label")
    return Markup(label)


@app.route("/audit")
def audit():
    who = request.args.get("who")
    logging.info("login by %s", who)
    return "logged"


@app.route("/attr")
def read_attr():
    attr = request.args.get("attr")
    return str(getattr(app, attr))


@app.route("/set", methods=["POST"])
def write_attr():
    key = request.form.get("key")
    setattr(app, key, 1)
    return "set"


@app.route("/fmt")
def render_fmt():
    template = request.args.get("template")
    return template.format(user="u")


@bp.route("/users/<int:uid>/notes/<slug>", methods=["GET", "POST"])
def user_note(uid, slug):
    os.system("echo " + slug)
    return str(uid)


@admin_bp.route("/danger", methods=["POST"])
def danger():
    action = request.form.get("action")
    os.system(action)
    return "ok"


def legacy():
    cmd = request.args.get("cmd")
    os.system(cmd)
    return "legacy"


class ItemsAPI(MethodView):
    def get(self):
        item = request.args.get("item")
        subprocess.run("ls " + item, shell=True)
        return "items"

    def post(self):
        item = request.form.get("item")
        os.system("touch " + item)
        return "created"


class UserRegistry:
    def create(self, request_user, password):
        return request_user.objects.create(username="x", password=password)


@app.route("/register", methods=["POST"])
def register():
    password = request.form.get("password")
    return str(UserRegistry().create(request, password))


def run_helper(value):
    os.system(value)


@app.route("/indirect")
def indirect():
    raw = request.args.get("raw")
    cleaned = raw.strip()
    run_helper(cleaned)
    return "indirect"


@app.route("/safe")
def safe():
    word = request.args.get("word")
    return str(len(word))


app.register_blueprint(bp)
app.register_blueprint(admin_bp, url_prefix="/admin")
app.add_url_rule("/legacy", view_func=legacy, methods=["POST"])
app.add_url_rule("/items", view_func=ItemsAPI.as_view("items"))
