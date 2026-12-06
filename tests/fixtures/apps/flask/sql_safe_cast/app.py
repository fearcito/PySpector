"""Fixture (SAFE): the numeric id is cast with int() before it reaches the f-string; bad input is a 400."""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "items.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, title TEXT)")
    if conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
        conn.executemany("INSERT INTO items (title) VALUES (?)", [("lamp",), ("desk",), ("chair",)])
        conn.commit()
    return conn


@app.route("/health")
def health():
    return "healthy"


@app.route("/item")
def item():
    try:
        item_id = int(request.args.get("id", "1"))
    except ValueError:
        return jsonify({"error": "id must be an integer"}), 400
    cur = get_db().cursor()
    cur.execute(f"SELECT id, title FROM items WHERE id = {item_id} ORDER BY id")  # SINK-CAST
    return jsonify([{"id": r[0], "title": r[1]} for r in cur.fetchall()])
