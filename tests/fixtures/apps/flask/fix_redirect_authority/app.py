"""Fixture (vulnerable): the request value becomes the HOST of a hardcoded-scheme redirect target and the app
names no allowed hosts anywhere: every legitimate use is off-site, so the redirect contract cannot be
inferred and the operator must refuse (no-safe-fix)."""
from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/go")
def go():
    host = request.args.get("host", "example.com")
    return redirect("https://" + host)


if __name__ == "__main__":
    app.run(port=5000)
