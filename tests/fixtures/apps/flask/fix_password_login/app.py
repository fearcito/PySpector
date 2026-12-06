"""Fixture (fix operators): registration stores the plaintext AND ``/login`` compares it in plaintext.

Hashing only the stored value would lock every user out, so the fix operator must refuse
(a plaintext comparison site exists in the same module).
"""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "login.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)")
    return conn


class _Manager:
    def create(self, **fields):
        conn = connect()
        conn.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                     (fields.get("username"), fields.get("password")))
        conn.commit()
        conn.close()
        return fields


class User:
    objects = _Manager()


@app.route("/health")
def health():
    return "healthy"


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    User.objects.create(username=username, password=request.form["password"])  # SINK-CREATE
    return jsonify({"status": "registered"}), 201


@app.route("/login", methods=["POST"])
def login():
    row = connect().execute("SELECT password FROM users WHERE username = ?", (request.form["username"],)).fetchone()
    if row is not None and row[0] == request.form["password"]:
        return jsonify({"status": "ok"})
    return jsonify({"status": "denied"}), 401
