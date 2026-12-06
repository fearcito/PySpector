"""Fixture (vulnerable): like fix_ssrf_preview, but a refused or failed fetch is NOT handled - it escapes the
handler as a server error.  A destination policy therefore breaks the legitimate control (the oracle's own
loopback health URL is also refused): the fix must come out ``regressed``."""
import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/preview")
def preview():
    url = request.args.get("url", "https://example.com")
    response = requests.get(url, timeout=3)
    return "previewed %d bytes" % len(response.content)


if __name__ == "__main__":
    app.run(port=5000)
