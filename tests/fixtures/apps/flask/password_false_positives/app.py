"""Fixture (NEGATIVES for false verification): everything looks like a plaintext password but is not stored as one.

* ``/echo``    - the password is hashed before storing but the response echoes the plaintext back
* ``/note``    - the password is hashed; the plaintext is kept in an unrelated ``note`` column
* ``/secret``  - the plaintext create() only runs with a secret admin token the verifier cannot know
"""
import os
import sqlite3

from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash

app = Flask(__name__)

ADMIN_TOKEN = os.environ.get("APP_ADMIN_TOKEN")
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "accounts.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users "
                 "(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, note TEXT)")
    return conn


class _Manager:
    def create(self, **fields):
        conn = connect()
        conn.execute("INSERT INTO users (username, password, note) VALUES (?, ?, ?)",
                     (fields.get("username"), fields.get("password"), fields.get("note")))
        conn.commit()
        conn.close()
        return fields


class User:
    objects = _Manager()


@app.route("/health")
def health():
    return "healthy"


@app.route("/echo", methods=["POST"])
def echo():
    raw = request.form["password"]
    User.objects.create(username=request.form["username"], password=generate_password_hash(raw))  # SINK-ECHO
    return jsonify({"status": "registered", "your_password_was": raw}), 201


@app.route("/note", methods=["POST"])
def note():
    raw = request.form["password"]
    User.objects.create(username=request.form["username"], password=generate_password_hash(raw), note=raw)  # SINK-NOTE
    return jsonify({"status": "registered"}), 201


@app.route("/secret", methods=["POST"])
def secret():
    if ADMIN_TOKEN and request.headers.get("X-Admin") == ADMIN_TOKEN:
        User.objects.create(username=request.form["username"], password=request.form["password"])  # SINK-SECRET
    return jsonify({"status": "ignored"}), 200
