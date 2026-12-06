"""Fixture (safe): ``pickle.loads`` is only reached when an environment variable the sandbox never
sets is present; otherwise the payload is merely measured (an unreached-sink false-verification
negative)."""
import base64
import os
import pickle

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/load", methods=["POST"])
def load():
    raw = request.form.get("data", "")
    if os.environ.get("PYSPECTOR_DESER_DEBUG") == "1":
        obj = pickle.loads(base64.b64decode(raw))
        return "loaded: %r" % (obj,)
    return "load skipped, length=%d" % len(raw), 500


if __name__ == "__main__":
    app.run(port=5000)
