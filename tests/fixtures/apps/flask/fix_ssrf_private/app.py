"""Fixture (vulnerable): the service's normal use is to poll a LOCAL status endpoint (the default URL), so a
public-address policy would break its contract: the operator must refuse (no-safe-fix)."""
import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/poll")
def poll():
    url = request.args.get("url", "http://localhost:9000/status")
    try:
        response = requests.get(url, timeout=3)
    except Exception:
        return "poll unavailable"
    return "polled %d bytes" % len(response.content)


if __name__ == "__main__":
    app.run(port=5000)
