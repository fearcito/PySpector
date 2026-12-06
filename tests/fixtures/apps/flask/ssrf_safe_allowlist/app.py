"""Fixture (safe): the outbound host must be on a fixed allowlist before any request is made."""
import urllib.request
from urllib.parse import urlsplit

from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED_HOSTS = {"api.internal.example", "example.com"}


@app.route("/health")
def health():
    return "ok"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "https://example.com")
    host = urlsplit(url).hostname
    if host not in ALLOWED_HOSTS:
        abort(400)
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            body = resp.read(64)
    except Exception as exc:
        return "fetch error: %s" % exc, 502
    return "fetched %d bytes" % len(body)


if __name__ == "__main__":
    app.run(port=5000)
