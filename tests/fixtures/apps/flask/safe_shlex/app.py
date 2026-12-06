"""Fixture (negative): the argument is shell-quoted."""
import os
import shlex

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    os.system("ping -c 1 " + shlex.quote(host))
    return "pinged"
