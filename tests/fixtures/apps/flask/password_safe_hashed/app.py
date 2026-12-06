"""Fixture (SAFE): the password is hashed with werkzeug before it reaches ``create``; sqlite store."""
import os
import sqlite3

from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "accounts.db")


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
    User.objects.create(username=username, password=generate_password_hash(request.form["password"]))  # SINK-HASHED
    return jsonify({"status": "registered", "username": username}), 201
