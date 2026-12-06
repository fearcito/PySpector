"""Fixture: POST JSON body, the tainted field has a required sibling."""
import os

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/api/jobs", methods=["POST"])
def create_job():
    data = request.get_json()
    job_type = data["job_type"]
    target = data["target"]
    priority = data.get("priority", 1)
    if job_type != "scan":
        return jsonify(error="unsupported"), 400
    os.system("scanner --priority %s %s" % (priority, target))
    return jsonify(ok=True)
