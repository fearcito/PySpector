"""Fixture: ORM injection through ``QuerySet.raw()`` and ``QuerySet.extra(where=...)``.

A Django-style manager API implemented over sqlite3 so the app runs on Flask alone: ``raw`` executes the SQL
it is given, ``extra(where=[...])`` splices the fragments into the WHERE clause (exactly the Django behaviour
the ORM002 rule is about).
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
    def _rows(self, sql, params=()):
        conn = connect()
        try:
            return [{"id": r[0], "title": r[1]} for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def raw(self, sql, params=()):
        if params:
            sql = sql.replace("%s", "?")
        return self._rows(sql, tuple(params))

    def extra(self, where=None, params=()):
        sql = "SELECT id, title FROM entries"
        if where:
            sql += " WHERE " + " AND ".join("(%s)" % clause for clause in where)
        return self._rows(sql, tuple(params))


class Entry:
    objects = Manager()


@app.route("/health")
def health():
    return "healthy"


@app.route("/entries/search")
def search():
    title = request.args.get("title", "")
    rows = Entry.objects.raw("SELECT id, title FROM entries WHERE title = '%s'" % title)  # SINK-RAW
    return jsonify(rows)


@app.route("/entries/filter")
def filter_entries():
    condition = request.args.get("where", "1=1")
    rows = Entry.objects.extra(where=[condition])  # SINK-EXTRA
    return jsonify(rows)
