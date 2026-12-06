"""Fixture: SQLAlchemy ``text()`` injection (needs SQLAlchemy; the tests skip when it is not installed).

Two vulnerable shapes: ``db.execute(text(f"..."))`` with an f-string and ``select(...).order_by(text(sort))``
with a raw ordering key.
"""
import os

from flask import Flask, jsonify, request
from sqlalchemy import create_engine, text

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "shop.db")
engine = create_engine("sqlite:///" + DB_PATH)

with engine.begin() as setup:
    setup.execute(text("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT)"))
    if setup.execute(text("SELECT COUNT(*) FROM products")).scalar() == 0:
        for name in ("anvil", "bellows", "chisel", "drill"):
            setup.execute(text("INSERT INTO products (name) VALUES (:n)"), {"n": name})


@app.route("/health")
def health():
    return "healthy"


@app.route("/products")
def products():
    name = request.args.get("name", "")
    with engine.connect() as conn:
        rows = conn.execute(text(f"SELECT id, name FROM products WHERE name = '{name}'")).fetchall()  # SINK-TEXT
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.route("/products/sorted")
def products_sorted():
    sort = request.args.get("sort", "id")
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT id, name FROM products ORDER BY " + sort)).fetchall()  # SINK-ORDER-TEXT
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])
