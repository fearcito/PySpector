"""Starlette / FastAPI request-source fixture for the Rust core (scanned as text/AST only, never imported).

Every statement the scanner must report carries ``# VULN <RULE> <source-kind>:<name>``; every statement
that looks dangerous but must stay silent carries ``# SAFE <reason>``.  The tests derive the expected
(rule, line) sets from these markers.  Handler names are unique: the engine keys functions by ``file::name``.
"""
import os
import pickle
import shlex
import subprocess

import urllib.request
from fastapi import FastAPI, Request
from starlette.applications import Starlette
from starlette.endpoints import HTTPEndpoint
from starlette.responses import PlainTextResponse
from starlette.routing import Mount, Route

fastapi_app = FastAPI()


# ---- Starlette endpoints (registered by Route / Mount / add_route) ----------------------------------

async def query_params(request):
    host = request.query_params.get("host", "localhost")
    os.system("ping " + host)  # VULN PY103 http-query:host
    return PlainTextResponse("ok")


async def query_params_item(request):
    host = request.query_params["host"]
    os.system("ping " + host)  # VULN PY103 http-query:host
    return PlainTextResponse("ok")


async def path_params(request):
    name = request.path_params["name"]
    os.system("cat " + name)  # VULN PY103 http-path:name
    return PlainTextResponse("ok")


async def json_body(request):
    data = await request.json()
    os.system(data["cmd"])  # VULN PY103 http-json:cmd
    return PlainTextResponse("ok")


async def form_body(request):
    form = await request.form()
    cmd = form.get("cmd")
    os.system(cmd)  # VULN PY103 http-form:cmd
    return PlainTextResponse("ok")


async def raw_body(request):
    body = await request.body()
    os.system(body.decode())  # VULN PY103 http-body
    return PlainTextResponse("ok")


async def header_value(request):
    who = request.headers.get("x-who")
    os.system("id " + who)  # VULN PY103 http-header:x-who
    return PlainTextResponse("ok")


async def cookie_value(request):
    sid = request.cookies.get("sid")
    os.system("session " + sid)  # VULN PY103 http-cookie:sid
    return PlainTextResponse("ok")


async def deserialize_body(request):
    body = await request.body()
    return PlainTextResponse(str(pickle.loads(body)))  # VULN PY002 http-body


async def run_in_shell(request):
    cmd = request.query_params.get("cmd")
    subprocess.run(cmd, shell=True)  # VULN PY106 http-query:cmd
    return PlainTextResponse("ok")


async def fetch_target(request):
    url = request.query_params.get("url")
    reply = urllib.request.urlopen(url)  # VULN SSRF_001 http-query:url
    return PlainTextResponse(str(reply))


async def annotated_helper(request: Request):
    os.system(request.query_params["q"])  # VULN PY103 http-query:q
    return PlainTextResponse("ok")


async def annotated_caller(request):
    return await annotated_helper(request)


class Echo(HTTPEndpoint):
    async def get(self, request):
        word = request.query_params.get("word")
        os.system("echo " + word)  # VULN PY103 http-query:word
        return PlainTextResponse("ok")

    async def post(self, request):
        payload = await request.json()
        os.system(payload["cmd"])  # VULN PY103 http-json:cmd
        return PlainTextResponse("ok")


async def mounted_inner(request):
    token = request.query_params.get("token")
    os.system("check " + token)  # VULN PY103 http-query:token
    return PlainTextResponse("ok")


async def added_route(request):
    arg = request.headers.get("x-arg")
    os.system(arg)  # VULN PY103 http-header:x-arg
    return PlainTextResponse("ok")


# ---- FastAPI: undecorated functions registered with add_api_route -----------------------------------

def api_registered(host: str):
    os.system("ping " + host)  # VULN PY103 http-query:host
    return {"ok": True}


def api_count(count: int):
    os.system("sleep " + str(count))  # SAFE numeric-annotation
    return {"ok": True}


async def numeric_path(request):
    n = request.path_params["n"]
    os.system("n " + n)  # SAFE int-converter
    return PlainTextResponse("ok")


async def api_with_request(request: Request):
    cookie = request.cookies.get("theme")
    os.system("theme " + cookie)  # VULN PY103 http-cookie:theme
    return {"ok": True}


# ---- safe look-alikes -------------------------------------------------------------------------------

async def safe_method(request):
    os.system("echo " + request.method)  # SAFE not-an-input-attribute
    return PlainTextResponse("ok")


async def safe_app_state(request):
    cmd = request.app.state.maintenance_cmd
    os.system(cmd)  # SAFE application-state
    return PlainTextResponse("ok")


async def safe_int(request):
    count = int(request.query_params.get("count", "1"))
    os.system("sleep " + str(count))  # SAFE int-coerced
    return PlainTextResponse("ok")


async def safe_quoted(request):
    word = shlex.quote(request.query_params.get("word", ""))
    os.system("echo " + word)  # SAFE shlex-quoted
    return PlainTextResponse("ok")


async def safe_inline_quote(request):
    os.system("echo " + shlex.quote(request.query_params.get("word", "")))  # SAFE inline-shlex
    return PlainTextResponse("ok")


async def safe_reflect_only(request):
    name = request.path_params["name"]
    return PlainTextResponse("hello " + name)


async def safe_unregistered(request):
    os.system(request.query_params["host"])  # SAFE no-handler-context
    return PlainTextResponse("ok")


async def client_response(session, url):
    # a client-side response is not a request; the existing `.json()` rule still calls it network data
    reply = await session.fetch(url)
    data = reply.json()
    os.system(data["cmd"])  # VULN PY103 network


routes = [
    Route("/query", query_params),
    Route("/query-item", query_params_item),
    Route("/path/{name}", path_params),
    Route("/json", json_body, methods=["POST"]),
    Route("/form", form_body, methods=["POST"]),
    Route("/body", raw_body, methods=["POST"]),
    Route("/header", header_value),
    Route("/cookie", cookie_value),
    Route("/deserialize", deserialize_body, methods=["POST"]),
    Route("/shell", run_in_shell),
    Route("/fetch", fetch_target),
    Route("/annotated", annotated_caller),
    Route("/echo", Echo),
    Route("/n/{n:int}", numeric_path),
    Mount("/inner", routes=[Route("/token", mounted_inner)]),
    Route("/safe/method", safe_method),
    Route("/safe/app-state", safe_app_state),
    Route("/safe/int", safe_int),
    Route("/safe/quoted", safe_quoted),
    Route("/safe/inline-quote", safe_inline_quote),
    Route("/safe/reflect/{name}", safe_reflect_only),
]
starlette_app = Starlette(routes=routes)
starlette_app.add_route("/added", added_route)
fastapi_app.add_api_route("/api/registered", api_registered)
fastapi_app.add_api_route("/api/request", api_with_request)
fastapi_app.add_api_route("/api/count", api_count)
