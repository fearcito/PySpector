import os

from flask import Blueprint, request

bp = Blueprint("routes", __name__)


@bp.route("/healthz")
def healthz():
    return "ok"


@bp.route("/convert")
def convert():
    name = request.args["file"]
    os.system(f"convert {name} out.png")
    return "converted"
