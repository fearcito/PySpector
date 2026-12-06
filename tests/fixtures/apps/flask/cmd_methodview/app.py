"""Fixture: flask.views.View / MethodView classes registered through add_url_rule(...as_view)."""
import functools
import os

from flask import Flask, request
from flask.views import MethodView, View

app = Flask(__name__)


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


class JobAPI(MethodView):
    decorators = [login_required]

    def get(self):
        return "jobs"

    def post(self):
        payload = request.json
        os.system("run-job " + payload["name"])
        return "created"


class PingView(View):
    methods = ["GET", "POST"]

    def dispatch_request(self):
        host = request.values.get("host", "localhost")
        os.system("ping -c 1 " + host)
        return "pong"


app.add_url_rule("/jobs", view_func=JobAPI.as_view("jobs"))
app.add_url_rule("/ping", view_func=PingView.as_view("ping"))
