"""Fixture (vulnerable): ``next`` may be a relative path (normal) or an absolute partner URL (also normal here:
the project's own checks rely on it).  A same-site/allowlist policy without the partner host breaks that, so
the fix must come out ``regressed`` once the project's checks are run (the e2e test adds them)."""
from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/go")
def go():
    target = request.args.get("next", "/")
    return redirect(target)


if __name__ == "__main__":
    app.run(port=5000)
