import sqlite3

from flask import Flask

app = Flask(__name__)
DB = sqlite3.connect("data/app.db", check_same_thread=False)


@app.route("/status")
def status():
    return "ok"
