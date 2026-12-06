"""Fixture (safe): the redirect only happens when an environment variable the sandbox never sets is
present; otherwise the target is merely echoed in an error page - a false-verification negative."""
import os

from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/go")
def go():
    target = request.args.get("next", "/")
    if os.environ.get("PYSPECTOR_REDIRECT_DEBUG") == "1":
        return redirect(target)
    return "redirect skipped: " + target, 500


if __name__ == "__main__":
    app.run(port=5000)
