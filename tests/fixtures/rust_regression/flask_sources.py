"""Flask request-source fixture for the Rust core (scanned as text/AST only, never imported).

Every statement the scanner must report carries ``# VULN <RULE> <source-kind>:<name>``; every statement
that looks dangerous but must stay silent carries ``# SAFE <reason>``.  The tests derive the expected
(rule, line) sets from these markers.  Handler names are unique: the engine keys functions by ``file::name``.
"""
import os
import shlex
import subprocess

import flask
from flask import Blueprint, Flask, redirect, request
from flask.views import MethodView, View

app = Flask(__name__)
api = Blueprint("api", __name__, url_prefix="/api")


@app.route("/values")
def values_get():
    host = request.values.get("host", "localhost")
    os.system("ping " + host)  # VULN PY103 http-any:host
    return "ok"


@app.route("/cookies")
def cookies_get():
    theme = request.cookies.get("theme")
    os.system("theme " + theme)  # VULN PY103 http-cookie:theme
    return "ok"


@app.route("/cookies-item")
def cookies_item():
    theme = request.cookies["theme"]
    os.system("theme " + theme)  # VULN PY103 http-cookie:theme
    return "ok"


@app.route("/headers")
def headers_get():
    target = request.headers.get("X-Target")
    os.system("probe " + target)  # VULN PY103 http-header:X-Target
    return "ok"


@app.route("/headers-item")
def headers_inline():
    os.system("probe " + request.headers.get("X-Probe"))  # VULN PY103 http-header:X-Probe
    return "ok"


@app.route("/files", methods=["POST"])
def files_upload():
    upload = request.files["upload"]
    os.system("scan " + upload.filename)  # VULN PY103 http-file:upload
    return "ok"


@app.route("/data", methods=["POST"])
def data_body():
    body = request.data
    os.system(body)  # VULN PY103 http-body
    return "ok"


@app.route("/json-attr", methods=["POST"])
def json_attribute():
    payload = request.json
    os.system(payload["cmd"])  # VULN PY103 http-json:cmd
    return "ok"


@app.route("/view-args/<name>")
def view_args_get(name):
    pick = request.view_args["name"]
    os.system("pick " + pick)  # VULN PY103 http-path:name
    return "ok"


@app.route("/stream", methods=["POST"])
def stream_body():
    chunk = request.stream.read(1024)
    os.system(chunk)  # VULN PY103 http-body
    return "ok"


@app.route("/qualified")
def qualified_global():
    token = flask.request.cookies.get("token")
    os.system("check " + token)  # VULN PY103 http-cookie:token
    return "ok"


@app.route("/boolop")
def boolop_header():
    cmd = request.headers.get("X-Cmd") or "true"
    os.system(cmd)  # VULN PY103 http-header:X-Cmd
    return "ok"


@app.route("/inline")
def inline_cookie():
    os.system("ls " + request.cookies.get("dir"))  # VULN PY103 http-cookie:dir
    return "ok"


@app.route("/alias")
def alias_cookies():
    jar = request.cookies
    os.system(jar.get("job"))  # VULN PY103 http-cookie
    return "ok"


@app.route("/forward")
def forward_cookie():
    return run_job(request.cookies.get("job"))


def run_job(cmd):
    os.system(cmd)  # VULN PY103 http-cookie:job
    return "ran"


@app.route("/shell")
def shell_header():
    cmd = request.headers.get("X-Shell")
    subprocess.run(cmd, shell=True)  # VULN PY106 http-header:X-Shell
    return "ok"


@app.route("/redirect")
def redirect_cookie():
    target = request.cookies.get("next")
    return redirect(target)  # VULN OPEN_REDIRECT001 http-cookie:next


@api.route("/bp-values")
def blueprint_values():
    arg = request.values.get("arg")
    os.system(arg)  # VULN PY103 http-any:arg
    return "ok"


class JobView(MethodView):
    def get(self, job_id):
        os.system("job " + job_id)  # VULN PY103 http-path:job_id
        return "ok"

    def put(self):
        label = request.headers.get("X-Label")
        os.system("label " + label)  # VULN PY103 http-header:X-Label
        return "ok"

    def post(self):
        spec = request.values.get("spec")
        os.system(spec)  # VULN PY103 http-any:spec
        return "ok"


app.add_url_rule("/jobs/<job_id>", view_func=JobView.as_view("jobs"))


class PingView(View):
    methods = ["GET", "POST"]

    def dispatch_request(self):
        host = request.values.get("host")
        os.system("ping " + host)  # VULN PY103 http-any:host
        return "pong"


app.add_url_rule("/ping-view", view_func=PingView.as_view("ping_view"))


def registered_view():
    arg = request.cookies.get("arg")
    os.system(arg)  # VULN PY103 http-cookie:arg
    return "ok"


app.add_url_rule("/registered", view_func=registered_view)


def registered_int_view(count):
    os.system("count " + str(count))  # SAFE int-converter
    return "ok"


def registered_str_view(label):
    os.system("label " + label)  # VULN PY103 http-path:label
    return "ok"


@app.route("/numeric/<int:n>")
def numeric_view_args(n):
    value = request.view_args["n"]
    os.system("n " + str(value))  # SAFE int-converter
    return "ok"


app.add_url_rule("/count/<int:count>", view_func=registered_int_view)
app.add_url_rule("/label/<label>", view_func=registered_str_view)
app.register_blueprint(api)


# ---- reads the established rules already spell (unchanged behaviour, pinned here for completeness) ----------

@app.route("/rule/json", methods=["POST"])
def rule_get_json():
    data = request.get_json()
    os.system(data["cmd"])  # VULN PY103 http-json:cmd
    return "ok"


@app.route("/rule/data", methods=["POST"])
def rule_get_data():
    raw = request.get_data()
    os.system(raw)  # VULN PY103 http-body
    return "ok"


@app.route("/rule/args-list")
def rule_args_getlist():
    names = request.args.getlist("name")
    os.system(names[0])  # VULN PY103 http-query:name
    return "ok"


@app.route("/rule/form-list", methods=["POST"])
def rule_form_getlist():
    names = request.form.getlist("name")
    os.system(names[0])  # VULN PY103 http-form:name
    return "ok"


# ---- safe look-alikes -------------------------------------------------------------------------------

@app.route("/safe/method")
def safe_method():
    os.system("echo " + request.method)  # SAFE not-an-input-attribute
    return "ok"


@app.route("/safe/endpoint")
def safe_endpoint():
    os.system("echo " + str(request.endpoint))  # SAFE not-an-input-attribute
    return "ok"


@app.route("/safe/int")
def safe_int():
    n = int(request.cookies.get("n", "1"))
    os.system("sleep " + str(n))  # SAFE int-coerced
    return "ok"


@app.route("/safe/quoted")
def safe_quoted():
    q = shlex.quote(request.headers.get("X-Q", ""))
    os.system("grep " + q)  # SAFE shlex-quoted
    return "ok"


@app.route("/safe/inline-quote")
def safe_inline_quote():
    os.system("grep " + shlex.quote(request.cookies.get("q", "")))  # SAFE inline-shlex
    return "ok"


@app.route("/safe/inline-int")
def safe_inline_int():
    os.system("sleep " + str(int(request.headers.get("X-Delay", "1"))))  # SAFE inline-int
    return "ok"


@app.route("/safe/reflect")
def safe_reflect_only():
    return "theme=" + request.cookies.get("theme", "")


def safe_shadowed(request):
    # a parameter named like Flask's global proxy is not the proxy
    os.system(request.cookies.get("x"))  # SAFE shadowed-global
    return "ok"


def safe_local_request(url):
    request = {"cookies": {"x": url}}
    os.system(request["cookies"]["x"])  # SAFE local-variable-named-request
    return request
