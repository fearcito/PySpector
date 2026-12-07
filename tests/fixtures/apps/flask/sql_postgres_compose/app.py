"""Fixture: SQL injection against PostgreSQL (the database the project's Compose file defines).

``/items`` concatenates ``name`` into a single-quoted literal and runs it with psycopg2.  The app reads
``DATABASE_URL`` (its Compose ``web`` service sets it to the ``db`` service) and creates its table on first use.
"""
import os

import psycopg2
from flask import Flask, jsonify, request

app = Flask(__name__)

DSN = os.environ.get("DATABASE_URL", "postgresql://app:secret@db:5432/shop")


def get_conn():
    conn = psycopg2.connect(DSN)
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS items (id SERIAL PRIMARY KEY, name TEXT)")
    cur.execute("SELECT COUNT(*) FROM items")
    if cur.fetchone()[0] == 0:
        cur.executemany("INSERT INTO items (name) VALUES (%s)", [("apple",), ("pear",), ("plum",)])
    return conn


@app.route("/health")
def health():
    return "ok"


@app.route("/items")
def items():
    name = request.args.get("name", "")
    cur = get_conn().cursor()
    cur.execute("SELECT id, name FROM items WHERE name = '" + name + "'")  # SINK-PG
    return jsonify([{"id": r[0], "name": r[1]} for r in cur.fetchall()])
