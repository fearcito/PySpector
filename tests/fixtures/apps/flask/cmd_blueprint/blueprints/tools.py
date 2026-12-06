import os

from flask import Blueprint, request

tools_bp = Blueprint("tools", __name__, url_prefix="/tools")


@tools_bp.route("/ping")
def ping():
    return "pong"


@tools_bp.route("/exec", methods=["POST"])
def run_tool():
    name = request.form["name"]
    os.system("tool " + name)
    return "done"
