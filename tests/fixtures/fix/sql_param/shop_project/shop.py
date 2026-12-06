"""A small sqlite3 data-access module: five statements built by string interpolation."""
import sqlite3


def connect():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)")
    conn.executemany("INSERT INTO products (name, price) VALUES (?, ?)",
                     [("lamp", 10), ("desk", 80), ("chair", 45), ("shelf", 30), ("Zoë's café", 5)])
    return conn


def find_by_name(conn, name):
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM products WHERE name = '" + name + "'")
    return cur.fetchall()


def cheaper_than(conn, price):
    cur = conn.cursor()
    cur.execute(f"SELECT id FROM products WHERE price < {price} ORDER BY id")
    return cur.fetchall()


def search(conn, term):
    cur = conn.cursor()
    cur.execute("SELECT id FROM products WHERE name LIKE '%%%s%%' ORDER BY id" % term)
    return cur.fetchall()


def page(conn, size):
    cur = conn.cursor()
    cur.execute("SELECT id FROM products ORDER BY id LIMIT %d" % size)
    return cur.fetchall()


def sorted_by(conn, column):
    cur = conn.cursor()
    cur.execute(f"SELECT id FROM products ORDER BY {column}")
    return cur.fetchall()
