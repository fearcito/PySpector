"""Fixture: cookie-jar file injection (cookie-file family).

``/session`` loads ``MozillaCookieJar(os.path.join(JARS, name))`` (no confinement) and crashes (500, traceback in
the log) when the file is not a jar; ``/export`` writes an LWP jar to the attacker-chosen path with ``save``;
``/safe`` only loads jars below JARS (basename).
"""
import os
from http.cookiejar import LWPCookieJar, MozillaCookieJar

from flask import Flask, request

app = Flask(__name__)

JARS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "jars")


@app.route("/health")
def health():
    return "healthy"


@app.route("/session")
def session():
    name = request.args.get("name", "default.txt")
    jar = MozillaCookieJar(os.path.join(JARS, name))  # sink: load
    jar.load(ignore_discard=True)
    return "loaded %d cookies" % len(jar)


@app.route("/export")
def export():
    name = request.args.get("name", "export.txt")
    jar = LWPCookieJar(os.path.join(JARS, name))  # sink: save
    jar.save(ignore_discard=True)
    return "saved"


@app.route("/safe")
def safe():
    name = os.path.basename(request.args.get("name", "default.txt"))
    path = os.path.join(JARS, name)
    if not os.path.exists(path):
        return "no such jar", 404
    jar = MozillaCookieJar(path)  # sink: safe
    jar.load(ignore_discard=True)
    return "loaded %d cookies" % len(jar)


if __name__ == "__main__":
    app.run(port=5000)
