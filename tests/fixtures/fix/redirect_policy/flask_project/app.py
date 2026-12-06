"""Login flow — redirects after sign-in/out go to ``next`` (Flask)."""
from urllib.parse import urlparse

from flask import Flask, redirect, request, url_for

app = Flask(__name__)

ALLOWED_REDIRECT_HOSTS = ("accounts.example.com", ".partner.example.org")


@app.route("/login", methods=["POST"])
def login():
    # ... credentials checked above in the real app ...
    nxt = request.args.get("next", "/dashboard")
    return redirect(nxt, code=303)  # back where the user came from


@app.route("/logout")
def logout():
    if urlparse(request.referrer or "").hostname == "internal":
        return redirect(url_for("login"))
    return redirect(request.args.get("return_to") or "/")


@app.route("/hop")
def hop():
    host = request.args.get("host", "accounts.example.com")
    return redirect("https://" + host + "/welcome")
