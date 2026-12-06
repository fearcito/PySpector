"""Fixture (negative): no shell, argv list."""
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    subprocess.run(["ping", "-c", "1", host], check=False)
    return "pinged"
