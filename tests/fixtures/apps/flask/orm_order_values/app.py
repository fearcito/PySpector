"""Fixture: ORM injection through ``order_by()`` (an ORDER BY key spliced verbatim) and ``values_list()`` (a column
expression spliced verbatim) - the unvalidated field-name shapes of Django ORM injection (CVE-2021-35042 style).
"""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "entries.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, title TEXT)")
    if conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 0:
        conn.executemany("INSERT INTO entries (title) VALUES (?)",
                         [("alpha",), ("bravo",), ("charlie",), ("delta",)])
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
            sql = "SELECT " + ", ".join(columns) + " FROM entries"
            return [list(r) for r in conn.execute(sql).fetchall()]
        finally:
            conn.close()


class Entry:
    objects = Manager()


@app.route("/health")
def health():
    return "healthy"


@app.route("/entries")
def entries():
    sort = request.args.get("sort", "id")
    return jsonify(Entry.objects.order_by(sort))  # SINK-ORDER


@app.route("/entries/column")
def column():
    field = request.args.get("field", "title")
    return jsonify(Entry.objects.values_list(field))  # SINK-VALUES
