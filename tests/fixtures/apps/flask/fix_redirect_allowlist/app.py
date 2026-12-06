"""Fixture (vulnerable): the request value becomes the HOST of a hardcoded-scheme redirect target; the app
knows the partner hosts it may send visitors to (ALLOWED_REDIRECT_HOSTS, shown on /partners) but does not
check against them."""
from flask import Flask, jsonify, redirect, request

app = Flask(__name__)

ALLOWED_REDIRECT_HOSTS = {"partner.example.com", "docs.example.com"}


@app.route("/health")
def health():
    return "ok"


@app.route("/partners")
def partners():
    return jsonify(sorted(ALLOWED_REDIRECT_HOSTS))


@app.route("/go")
def go():
    host = request.args.get("host", "docs.example.com")
    return redirect("https://" + host)


if __name__ == "__main__":
    app.run(port=5000)
