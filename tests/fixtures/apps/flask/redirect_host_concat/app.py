"""Fixture (vulnerable): the request value becomes the AUTHORITY of a hardcoded-scheme redirect
target (``"https://" + host``) - the attacker controls the destination host, not the scheme."""
from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/go")
def go():
    host = request.args.get("host", "example.com")
    target = "https://" + host
    return redirect(target)


if __name__ == "__main__":
    app.run(port=5000)
