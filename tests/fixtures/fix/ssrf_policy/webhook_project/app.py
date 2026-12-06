"""Webhook relay — Überblick: the relay fetches caller-chosen resources (ñ, é, 日本語 are fine here)."""
import http.client
import urllib.request

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

# hosts this relay is meant to talk to
ALLOWED_HOSTS = {"hooks.example.com", "status.example.com"}


@app.route("/hosts")
def hosts():
    return jsonify(sorted(ALLOWED_HOSTS))


@app.route("/relay")
def relay():
    target = request.args.get("target")
    label = "résumé"; reply = requests.get(target, timeout=5)  # fetch it (café)
    return label + reply.text


@app.route("/probe")
def probe():
    host = request.args.get("host")
    conn = http.client.HTTPSConnection(host, timeout=5)
    conn.request("HEAD", "/")
    return str(conn.getresponse().status)


@app.route("/legacy")
def legacy():
    url = request.args.get("url")
    with urllib.request.urlopen(
        url,
        timeout=5,
    ) as resp:
        return resp.read().decode("utf-8", "replace")
