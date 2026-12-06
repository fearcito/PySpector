"""Fixture (fix operators): an interpolated ``ORDER BY`` key (sqlite3).

An identifier cannot be bound as a parameter: the fix operator refuses unless a recipe supplies an allowlist
of sort columns, in which case the key goes through a guard.  ``/items?sort=rowid`` sorts the rows.
"""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "items.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, title TEXT)")
    if conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
        conn.executemany("INSERT INTO items (title) VALUES (?)",
                         [("lamp",), ("desk",), ("chair",), ("shelf",)])
        conn.commit()
    return conn


@app.route("/health")
def health():
    return "healthy"


@app.route("/items")
def items():
    sort = request.args.get("sort", "id")
    rows = get_db().execute(f"SELECT id, title FROM items ORDER BY {sort}").fetchall()  # SINK-ORDER
    return jsonify([{"id": r[0], "title": r[1]} for r in rows])
