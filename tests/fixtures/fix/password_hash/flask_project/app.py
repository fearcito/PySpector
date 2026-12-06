"""Registration module of a project whose login lives in another module (auth.py)."""
from flask import Flask, request

from models import User

app = Flask(__name__)


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    User.objects.create(username=username, password=request.form["password"])
    return "registered", 201
