"""Fixture (SAFE): the same ORM calls, but the ordering key / column is mapped through an explicit allowlist."""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "entries.db")
SORTS = {"id": "id", "title": "title", "newest": "id DESC"}
COLUMNS = {"id": "id", "title": "title"}


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, title TEXT)")
    if conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 0:
        conn.executemany("INSERT INTO entries (title) VALUES (?)", [("alpha",), ("bravo",), ("charlie",)])
        conn.commit()
    return conn


class Manager:
    def order_by(self, *fields):
        conn = connect()
        try:
            sql = "SELECT id, title FROM entries ORDER BY " + ", ".join(fields)
            return [{"id": r[0], "title": r[1]} for r in conn.execute(sql).fetchall()]
        finally:
            conn.close()

    def values_list(self, *columns):
        conn = connect()
        try:
            return [list(r) for r in conn.execute("SELECT " + ", ".join(columns) + " FROM entries").fetchall()]
        finally:
            conn.close()


class Entry:
    objects = Manager()


@app.route("/health")
def health():
    return "healthy"


@app.route("/entries")
def entries():
    sort = SORTS.get(request.args.get("sort", "id"), "id")
    return jsonify(Entry.objects.order_by(sort))  # SINK-ORDER-SAFE


@app.route("/entries/column")
def column():
    field = request.args.get("field", "title")
    if field not in COLUMNS:
        return jsonify({"error": "unknown column"}), 400
    return jsonify(Entry.objects.values_list(COLUMNS[field]))  # SINK-VALUES-SAFE
