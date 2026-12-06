"""Fixture (fix operators): Django-style ``order_by()`` / ``values_list()`` with request-controlled field names.

``Entry`` declares its fields (``*Field(...)`` calls, as a Django/SQLAlchemy model does), so the fix operator can
derive the allowlist from the model.  ``/other`` orders a manager it receives as a parameter: the model is
statically unknowable there and the fix is refused.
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


class Field:
    def __init__(self, **options):
        self.options = options


class IntegerField(Field):
    pass


class CharField(Field):
    pass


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
    id = IntegerField(primary_key=True)
    rowid = IntegerField(db_column="rowid")      # sqlite's implicit row id, exposed as a field
    title = CharField(max_length=80)
    objects = Manager()


def listing(manager, sort):
    return manager.order_by(sort)  # SINK-PARAM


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


@app.route("/other")
def other():
    return jsonify(listing(Entry.objects, request.args.get("sort", "id")))
