"""Fixture: SQL injection through a ``LIKE '%...%'`` search posted as a form (percent-format), JSON object output."""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "notes.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT)")
    if conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0] == 0:
        conn.executemany("INSERT INTO notes (body) VALUES (?)",
                         [("buy milk",), ("call alice",), ("book flights",), ("pay rent",)])
        conn.commit()
    return conn


@app.route("/health")
def health():
    return "healthy"


@app.route("/search", methods=["POST"])
def search():
    q = request.form.get("q", "")
    cur = get_db().cursor()
    cur.execute("SELECT id, body FROM notes WHERE body LIKE '%%%s%%'" % q)  # SINK-LIKE
    return jsonify({"results": [{"id": r[0], "body": r[1]} for r in cur.fetchall()]})
