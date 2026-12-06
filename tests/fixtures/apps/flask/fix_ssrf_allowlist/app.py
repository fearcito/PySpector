"""Fixture (vulnerable): the service is meant to fetch from a known set of hosts (ALLOWED_HOSTS, advertised on
/hosts) but never checks the requested URL against it."""
import urllib.request

from flask import Flask, jsonify, request

app = Flask(__name__)

# the hosts this service is meant to fetch from
ALLOWED_HOSTS = ("api.example.com", "cdn.example.com")


@app.route("/health")
def health():
    return "ok"


@app.route("/hosts")
def hosts():
    return jsonify(sorted(ALLOWED_HOSTS))


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "https://api.example.com/status")
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            body = resp.read(64)
    except Exception:
        return "fetch unavailable"
    return "fetched %d bytes" % len(body)


if __name__ == "__main__":
    app.run(port=5000)
