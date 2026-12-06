import subprocess

from flask import Blueprint, request

audit_bp = Blueprint("audit", __name__)


@audit_bp.get("/trace")
def trace():
    host = request.args.get("host")
    subprocess.call("traceroute " + host, shell=True)
    return "traced"
