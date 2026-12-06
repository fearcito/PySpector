"""Fixture (SAFE): PBKDF2-hashed password in an in-memory store that the admin dump route exposes."""
import hashlib
import os
from dataclasses import dataclass

from flask import Flask, jsonify, request

app = Flask(__name__)

STORE = {}


def hash_password(raw):
    salt = os.urandom(8)
    return "pbkdf2$%s$%s" % (salt.hex(), hashlib.pbkdf2_hmac("sha256", raw.encode(), salt, 1000).hex())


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
    account.password = hash_password(request.form["password"])
    account.save()  # SINK-SAVE-HASHED
    return jsonify({"status": "created"}), 201


@app.route("/admin/users")
def admin_users():
    return jsonify(sorted(STORE.values(), key=lambda row: row["username"]))
