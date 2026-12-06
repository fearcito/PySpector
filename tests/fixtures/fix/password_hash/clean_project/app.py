"""Registration only; nothing in this project compares a stored credential."""
from flask import Flask, request

from models import User

app = Flask(__name__)


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    confirm = request.form["confirm"]
    if password != confirm:
        return "mismatch", 400
    if password == "":
        return "empty", 400
    User.objects.create(username=username, password=password)
    return "registered", 201
