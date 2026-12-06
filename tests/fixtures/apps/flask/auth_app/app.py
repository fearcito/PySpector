"""Fixture: authentication hints (decorators, before_request guard on a blueprint)."""
import os

from flask import Blueprint, Flask, abort, request
from flask_login import current_user, login_required

app = Flask(__name__)
private = Blueprint("private", __name__, url_prefix="/private")


@app.route("/public")
def public():
    return "public"


@app.route("/profile")
@login_required
def profile():
    return "profile"


@private.before_request
def guard():
    if not current_user.is_authenticated:
        abort(401)


@private.route("/run")
def private_run():
    os.system("echo " + request.args.get("q", ""))
    return "ok"


app.register_blueprint(private)
