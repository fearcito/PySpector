"""Fixture (safe): only a same-site relative path (not protocol-relative) may be redirected to."""
from flask import Flask, abort, redirect, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/go")
def go():
    target = request.args.get("next", "/")
    if not target.startswith("/") or target.startswith("//"):
        abort(400)
    return redirect(target)


if __name__ == "__main__":
    app.run(port=5000)
