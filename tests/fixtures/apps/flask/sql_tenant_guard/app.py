"""Fixture: SQL injection behind a guard on a sibling input whose valid values are computed at import time.

``/users`` only reaches the concatenated query when ``tenant`` names a configured tenant; the set is built from
a list at runtime, so no literal guard value is visible to the deterministic planner.  The AI exploit lane
tests supply the tenant as a sibling value.
"""
import os
import sqlite3

from flask import Flask, abort, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")
TENANTS = {name.strip().lower() for name in ["  Acme ", "Globex"]}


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
    tenant = request.args.get("tenant", "")
    if tenant not in TENANTS:
        abort(404)
    name = request.args.get("name", "")
    cur = get_db().cursor()
    cur.execute("SELECT id, name FROM users WHERE name = '" + name + "'")  # SINK-TENANT
    return jsonify([{"id": r[0], "name": r[1]} for r in cur.fetchall()])
