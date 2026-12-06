"""Fixture (vulnerable): a link-preview endpoint fetches whatever URL the request names.

The handler reports an unreachable (or refused) destination in the body with a 200, so a destination policy
that refuses a target does not turn normal use into an error."""
import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/preview")
def preview():
    url = request.args.get("url", "https://example.com")
    try:
        response = requests.get(url, timeout=3)
    except Exception:
        return "preview unavailable"
    return "previewed %d bytes" % len(response.content)


if __name__ == "__main__":
    app.run(port=5000)
