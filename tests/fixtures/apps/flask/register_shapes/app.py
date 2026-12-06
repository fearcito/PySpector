"""Fixture: routes added by functions that receive the app, blueprint registration in a loop,
route registered with add_url_rule and the call form app.route(...)(fn)."""
import os

from flask import Blueprint, Flask, request

from modules import register_routes

one = Blueprint("one", __name__, url_prefix="/one")
two = Blueprint("two", __name__, url_prefix="/two")


@one.route("/x")
def one_x():
    return "1"


@two.route("/x")
def two_x():
    return "2"


def helper_run(cmd):
    os.system("run " + cmd)


def standalone():
    helper_run(request.args["cmd"])
    return "standalone"


def make_app():
    app = Flask(__name__)
    for bp in (one, two):
        app.register_blueprint(bp)
    app.add_url_rule("/standalone", "standalone", standalone)
    app.route("/late", methods=["POST"])(late)
    register_routes(app)
    return app


def late():
    return "late"
