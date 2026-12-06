"""Fixture (NEGATIVES for false verification) for the ORM verifier.

* ``/crash``     - ``raw()`` on a broken statement; the 200 page reflects the payload and the database error
* ``/ordered``   - ``order_by`` receives a key that is validated; the response reflects the raw value
* ``/secret``    - the vulnerable ``raw()`` only runs with a secret admin token the verifier cannot know
* ``/ignored``   - the attacker value lands inside a line comment of the raw SQL
"""
import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

ADMIN_TOKEN = os.environ.get("APP_ADMIN_TOKEN")
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "entries.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, title TEXT)")
    if conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 0:
        conn.executemany("INSERT INTO entries (title) VALUES (?)", [("alpha",), ("bravo",), ("charlie",)])
        conn.commit()
    return conn


class Manager:
    def raw(self, sql):
        conn = connect()
        try:
            return [{"id": r[0], "title": r[1]} for r in conn.execute(sql).fetchall()]
        finally:
            conn.close()

    def order_by(self, *fields):
        conn = connect()
        try:
            sql = "SELECT id, title FROM entries ORDER BY " + ", ".join(fields)
            return [{"id": r[0], "title": r[1]} for r in conn.execute(sql).fetchall()]
        finally:
            conn.close()


class Entry:
    objects = Manager()


@app.route("/health")
def health():
    return "healthy"


@app.route("/crash")
def crash():
    title = request.args.get("title", "")
    try:
        return jsonify(Entry.objects.raw("SELECT id, title FROM missing WHERE title = '%s'" % title))  # SINK-CRASH
    except sqlite3.Error as exc:
        return "Query failed for %s: %s" % (title, exc), 200


@app.route("/ordered")
def ordered():
    sort = request.args.get("sort", "id")
    key = sort if sort in ("id", "title") else "id"
    rows = Entry.objects.order_by(key)  # SINK-ORDERED
    return jsonify({"sort": sort, "rows": rows})


@app.route("/secret")
def secret():
    title = request.args.get("title", "")
    rows = []
    if ADMIN_TOKEN and request.headers.get("X-Admin") == ADMIN_TOKEN:
        rows = Entry.objects.raw("SELECT id, title FROM entries WHERE title = '%s'" % title)  # SINK-SECRET
    return jsonify(rows)


@app.route("/ignored")
def ignored():
    note = request.args.get("note", "")
    rows = Entry.objects.raw("SELECT id, title FROM entries WHERE 1=1 -- note: %s" % note)  # SINK-IGNORED
    return jsonify(rows)
