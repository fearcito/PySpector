"""Fixture (NEGATIVES for false verification): handlers whose responses may LOOK injected but are not.

* ``/crash``       - broken statement; the 200 page reflects the payload and the database error text
* ``/ignores``     - the attacker value lands inside a line comment: the result never depends on it
* ``/unreached``   - the vulnerable statement only runs with a secret debug token the verifier cannot know
* ``/stripped``    - quotes are removed from the value, so the literal can never be closed
"""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DEBUG_TOKEN = os.environ.get("APP_DEBUG_TOKEN")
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


@app.route("/crash")
def crash():
    name = request.args.get("name", "")
    query = "SELECT id, name FROM missing_table WHERE name = '" + name + "'"
    try:
        get_db().execute(query)  # SINK-CRASH
    except sqlite3.Error as exc:
        return "Query failed: %s (%s)" % (query, exc), 200
    return "ok"


@app.route("/ignores")
def ignores():
    name = request.args.get("name", "")
    rows = get_db().execute("SELECT id, name FROM users WHERE 1=1 -- filter: " + name).fetchall()  # SINK-IGNORES
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.route("/unreached")
def unreached():
    name = request.args.get("name", "")
    if DEBUG_TOKEN and request.headers.get("X-Debug") == DEBUG_TOKEN:
        rows = get_db().execute("SELECT id, name FROM users WHERE name = '" + name + "'").fetchall()  # SINK-UNREACHED
    else:
        rows = []
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.route("/stripped")
def stripped():
    name = request.args.get("name", "").replace("'", "").replace('"', "")
    rows = get_db().execute("SELECT id, name FROM users WHERE name = '" + name + "'").fetchall()  # SINK-STRIPPED
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])
