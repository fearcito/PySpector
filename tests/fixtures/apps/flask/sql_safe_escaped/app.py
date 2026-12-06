"""Fixture (SAFE): single quotes are doubled before the value is concatenated into a quoted literal."""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT)")
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        conn.executemany("INSERT INTO users (name) VALUES (?)", [("alice",), ("bob",), ("carol",)])
        conn.commit()
    return conn


@app.route("/health")
def health():
    return "healthy"


@app.route("/users")
def users():
    name = request.args.get("name", "").replace("'", "''")
    cur = get_db().cursor()
    cur.execute("SELECT id, name FROM users WHERE name = '" + name + "'")  # SINK-ESCAPED
    return jsonify([{"id": r[0], "name": r[1]} for r in cur.fetchall()])
