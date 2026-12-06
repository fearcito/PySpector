import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/a/run")
def run_a():
    os.system("echo " + request.args["x"])
    return "a"
