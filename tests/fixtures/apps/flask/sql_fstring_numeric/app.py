"""Fixture: SQL injection into an unquoted numeric slot followed by more SQL (``ORDER BY``), HTML output.

Two vulnerable shapes: an f-string with a trailing ``ORDER BY`` (``/item``) and a ``%``-formatted ``IN (...)``
list (``/items``) whose slot sits inside parentheses.
"""
import os
import sqlite3

from flask import Flask, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "items.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, title TEXT, price INTEGER)")
    if conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
        conn.executemany("INSERT INTO items (title, price) VALUES (?, ?)",
                         [("lamp", 10), ("desk", 80), ("chair", 45), ("shelf", 30)])
        conn.commit()
    return conn


def render(rows):
    return "<html><body><ul>" + "".join("<li>%s: %s</li>" % (r[0], r[1]) for r in rows) + "</ul></body></html>"


@app.route("/health")
def health():
    return "healthy"


@app.route("/item")
def item():
    item_id = request.args.get("id", "1")
    cur = get_db().cursor()
    cur.execute(f"SELECT id, title FROM items WHERE id = {item_id} ORDER BY id")  # SINK-NUMERIC
    return render(cur.fetchall())


@app.route("/items")
def items():
    ids = request.args.get("ids", "1")
    cur = get_db().cursor()
    cur.execute("SELECT id, title FROM items WHERE id IN (%s) ORDER BY title" % ids)  # SINK-IN-LIST
    return render(cur.fetchall())
