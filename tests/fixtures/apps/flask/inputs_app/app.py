"""Fixture: every request-input shape the handler analysis understands."""
import os

from flask import Flask, request

app = Flask(__name__)

COMMON = "/api"
SEARCH = COMMON + "/search"


@app.route(SEARCH, methods=["GET", "POST"])
def search():
    q = request.args["q"]
    page = request.args.get("page", 1, type=int)
    limit = int(request.args.get("limit"))
    token = request.headers.get("X-Token")
    session_id = request.cookies["sid"]
    os.system("grep " + q)
    return "%s %s %s %s %s" % (q, page, limit, token, session_id)


@app.route("/api/profile", methods=["POST"])
def profile():
    body = request.get_json(silent=True) or {}
    name = body["user"]["name"]
    age = body.get("age", 0)
    return name + str(age)


@app.route("/api/upload", methods=["POST"])
def upload():
    f = request.files["doc"]
    title = request.form["title"]
    note = request.form.get("note", "")
    return f.filename + title + note


@app.route("/api/raw", methods=["POST"])
def raw():
    return request.get_data(as_text=True)


@app.route("/api/mixed", methods=["POST"])
def mixed():
    who = request.values.get("who", "me")
    return who
