"""Fixture: path converters; the tainted value travels in a string path segment."""
import os

from flask import Flask

app = Flask(__name__)


@app.route("/user/<int:uid>/ping/<host>")
def ping_user(uid, host):
    os.system("ping -c 1 " + host)
    return "pinged %d" % uid


@app.route("/archive/<path:name>")
def archive(name):
    os.system("tar tf " + name)
    return "listed"


@app.route("/package/<uuid:pid>")
def package(pid):
    return str(pid)


@app.route("/color/<any(red,green):color>")
def color(color):
    return color
