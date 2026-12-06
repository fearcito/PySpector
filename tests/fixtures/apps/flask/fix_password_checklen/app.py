"""Fixture (fix operators): the credential column is a legacy short column (CHECK length < 32).

A hash does not fit: the fix blocks the plaintext exploit but breaks the legitimate registration, so the proof
sandwich must report ``regressed``.
"""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "legacy.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, "
                 "password TEXT CHECK (length(password) < 32))")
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
