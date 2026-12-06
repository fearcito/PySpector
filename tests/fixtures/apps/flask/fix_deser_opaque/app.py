"""Fixture (vulnerable, NOT fixable): the unpickled object is used as a rich object (methods are called on it)
and its classes are defined elsewhere: nothing says which classes may be built, so the operator must refuse."""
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
    job = pickle.loads(base64.b64decode(raw))  # sink
    return job.describe()


if __name__ == "__main__":
    app.run(port=5000)
