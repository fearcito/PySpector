"""Query helpers that evaluate request values with eval()."""
from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "ok"


@app.route("/count")
def count():
    n = int(eval(request.args["n"]))
    return "count=%d" % n


@app.route("/rows")
def rows():
    chosen = eval(request.args.get("rows", "[1, 2]"))
    return "rows=%s café" % (chosen,)


@app.route("/config")
def config():
    cfg = eval(request.data)
    return str(cfg["name"])


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr", "1+1")))


@app.route("/names")
def names():
    return str(eval(request.args["e"], {"unit": 3}))


@app.route("/wrap")
def wrap():
    return str(eval("[" + request.args["items"] + "]"))


@app.route("/run")
def run():
    exec(request.args["code"])
    return "done"


@app.route("/maybe")
def maybe():
    return str(eval(request.args["x"]))
