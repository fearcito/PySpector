"""Fixture: SQL injection through string concatenation into a single-quoted literal (sqlite3).

Vulnerable shapes: ``'...' + name + '...'`` concatenation (``/users``) and a second handler that builds the
statement with an f-string and a trailing ``ORDER BY`` (``/by-email``); both return JSON row lists.
"""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        conn.executemany("INSERT INTO users (name, email) VALUES (?, ?)",
                         [("alice", "alice@example.test"), ("bob", "bob@example.test"),
                          ("carol", "carol@example.test")])
        conn.commit()
    return conn


@app.route("/health")
def health():
    return "healthy"


@app.route("/users")
def users():
    name = request.args.get("name", "")
    cur = get_db().cursor()
    cur.execute("SELECT id, name FROM users WHERE name = '" + name + "'")  # SINK-CONCAT
    return jsonify([{"id": r[0], "name": r[1]} for r in cur.fetchall()])


@app.route("/by-email")
def by_email():
    email = request.args.get("email", "")
    conn = get_db()
    rows = conn.execute(f"SELECT id, name FROM users WHERE email = '{email}' ORDER BY id").fetchall()  # SINK-FSTRING
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])
