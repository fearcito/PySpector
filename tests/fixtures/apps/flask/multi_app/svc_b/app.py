import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/b/run", methods=["POST"])
def run_b():
    os.system("echo " + request.form["y"])
    return "b"
