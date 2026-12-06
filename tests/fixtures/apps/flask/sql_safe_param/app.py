"""Fixture (SAFE): the same lookups as ``sql_concat_quoted`` but with bound parameters."""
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
    cur.execute("SELECT id, name FROM users WHERE name = ?", (name,))  # SINK-PARAM
    return jsonify([{"id": r[0], "name": r[1]} for r in cur.fetchall()])
