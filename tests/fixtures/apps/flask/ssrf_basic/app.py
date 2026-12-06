"""Fixture (vulnerable): the whole outbound URL comes from a request query parameter."""
import urllib.request

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "https://example.com")
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            body = resp.read(64)
    except Exception as exc:
        return "fetch error: %s" % exc, 502
    return "fetched %d bytes" % len(body)


if __name__ == "__main__":
    app.run(port=5000)
