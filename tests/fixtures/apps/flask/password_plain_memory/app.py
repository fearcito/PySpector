"""Fixture: signup assigns the raw password to a model field and ``save()``s it into an in-memory store.

There is no database file: the store is a dict, readable only through the app's own ``/admin/users`` dump
route (a debug listing that includes every field).  Sink shape: ``account.save()`` where the receiver's
repr carries the password (dataclass).
"""
from dataclasses import dataclass

from flask import Flask, jsonify, request

app = Flask(__name__)

STORE = {}


@dataclass
class Account:
    username: str
    password: str = ""

    def save(self):
        STORE[self.username] = {"username": self.username, "password": self.password}


@app.route("/health")
def health():
    return "healthy"


@app.route("/signup", methods=["POST"])
def signup():
    account = Account(username=request.form["username"])
    account.password = request.form["password"]
    account.save()  # SINK-SAVE
    return jsonify({"status": "created"}), 201


@app.route("/admin/users")
def admin_users():
    return jsonify(sorted(STORE.values(), key=lambda row: row["username"]))
