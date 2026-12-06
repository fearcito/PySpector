"""Fixture (safe): the outbound request only happens when an environment variable the sandbox never
sets is present; otherwise the URL is merely echoed back (including in the error page) - a
false-verification negative."""
import os
import urllib.request

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "https://example.com")
    if os.environ.get("PYSPECTOR_SSRF_DEBUG") == "1":
        with urllib.request.urlopen(url, timeout=3) as resp:
            return "fetched %d bytes" % len(resp.read(64))
    return "fetch skipped for: " + url, 500


if __name__ == "__main__":
    app.run(port=5000)
