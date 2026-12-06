"""Fixture (fix operators): registration stores the submitted password verbatim, two ways.

``/register`` goes through a Django-style ``Model.objects.create(password=...)``; ``/register-sql`` binds the password
to the ``password`` column of a literal ``INSERT``.  Both land in ``accounts.db``; there is no login route (the
stored value is never compared in this module).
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


@app.route("/register-sql", methods=["POST"])
def register_sql():
    username = request.form["username"]
    password = request.form["password"]
    conn = connect()
    conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))  # SINK-SQL
    conn.commit()
    conn.close()
    return jsonify({"status": "registered", "username": username}), 201
