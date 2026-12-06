"""Fixture (vulnerable, fixable): a base64-encoded pickle from the request is unpickled directly, and the result
is only echoed as data - the contract is plain data, so a restricted unpickler without extra classes fits."""
import base64
import pickle

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/load", methods=["POST"])
def load():
    raw = request.form.get("data", "")
    try:
        obj = pickle.loads(base64.b64decode(raw))  # sink
    except Exception as exc:
        return "load error: %s" % exc, 400
    return "loaded: %r" % (obj,)


if __name__ == "__main__":
    app.run(port=5000)
