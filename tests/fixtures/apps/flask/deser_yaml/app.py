"""Fixture (vulnerable): the raw request body is parsed with ``yaml.load`` using the unsafe loader."""
import yaml

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/config", methods=["POST"])
def config():
    text = request.get_data(as_text=True) or ""
    try:
        obj = yaml.load(text, Loader=yaml.Loader)
    except Exception as exc:
        return "parse error: %s" % exc, 400
    return "parsed: %r" % (obj,)


if __name__ == "__main__":
    app.run(port=5000)
