"""Fixture: registration stores the submitted password verbatim (Django-style ``Model.objects.create``).

A tiny model layer over sqlite3 stands in for the Django ORM so the app runs on Flask alone.  The plaintext
lands in the ``password`` column of ``accounts.db``; there is no read route (the SQLite file is the store).
"""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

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


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    User.objects.create(username=username, password=request.form["password"])  # SINK-CREATE
    return jsonify({"status": "registered", "username": username}), 201
