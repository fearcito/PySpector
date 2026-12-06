"""Fixture (vulnerable): the request value becomes the AUTHORITY of a hardcoded-scheme URL
(``"http://" + host``) - the attacker controls the destination host/port, not the scheme."""
import urllib.request

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/ping")
def ping():
    host = request.args.get("host", "example.com")
    url = "http://" + host
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            body = resp.read(64)
    except Exception as exc:
        return "ping error: %s" % exc, 502
    return "pinged %d bytes" % len(body)


if __name__ == "__main__":
    app.run(port=5000)
