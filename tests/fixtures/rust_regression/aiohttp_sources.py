"""aiohttp request-source fixture for the Rust core (scanned as text/AST only, never imported).

Every statement the scanner must report carries ``# VULN <RULE> <source-kind>:<name>``; every statement
that looks dangerous but must stay silent carries ``# SAFE <reason>``.  The tests derive the expected
(rule, line) sets from these markers, so the file may be edited freely as long as the markers stay on
the dangerous line.  Handler names are unique: the engine keys functions by ``file::name``.
"""
import os
import shlex
import subprocess

import aiohttp
from aiohttp import web

routes = web.RouteTableDef()


# ---- handlers registered with RouteTableDef decorators (the engine seeds these itself) -------------

@routes.get("/deco/query")
async def deco_query(request):
    host = request.query.get("host", "localhost")
    os.system("ping " + host)  # VULN PY103 http-query:host
    return web.Response(text="ok")


@routes.post("/deco/cookie")
async def deco_cookie(request):
    sid = request.cookies.get("sid")
    os.system("session " + sid)  # VULN PY103 http-cookie:sid
    return web.Response(text="ok")


# ---- handlers registered by call: nothing but the registration marks them as handlers -------------

async def h_query(request):
    host = request.query.get("host", "localhost")
    os.system("ping " + host)  # VULN PY103 http-query:host
    return web.Response(text="ok")


async def h_query_item(request):
    host = request.query["host"]
    os.system("ping " + host)  # VULN PY103 http-query:host
    return web.Response(text="ok")


async def h_match_info(request):
    name = request.match_info["name"]
    os.system("cat " + name)  # VULN PY103 http-path:name
    return web.Response(text="ok")


async def h_match_info_get(request):
    name = request.match_info.get("name")
    os.system("cat " + name)  # VULN PY103 http-path:name
    return web.Response(text="ok")


async def h_post(request):
    form = await request.post()
    cmd = form.get("cmd")
    os.system(cmd)  # VULN PY103 http-form:cmd
    return web.Response(text="ok")


async def h_json(request):
    body = await request.json()
    os.system(body["cmd"])  # VULN PY103 http-json:cmd
    return web.Response(text="ok")


async def h_text(request):
    text = await request.text()
    os.system(text)  # VULN PY103 http-body
    return web.Response(text="ok")


async def h_read(request):
    raw = await request.read()
    os.system(raw.decode())  # VULN PY103 http-body
    return web.Response(text="ok")


async def h_headers(request):
    who = request.headers.get("X-Who")
    os.system("id " + who)  # VULN PY103 http-header:X-Who
    return web.Response(text="ok")


async def h_cookies(request):
    job = request.cookies.get("job")
    os.system(job)  # VULN PY103 http-cookie:job
    return web.Response(text="ok")


async def h_rel_url(request):
    target = request.rel_url.query.get("target")
    os.system("fetch " + target)  # VULN PY103 http-query:target
    return web.Response(text="ok")


async def h_multipart(request):
    reader = await request.multipart()
    field = await reader.next()
    data = await field.read()
    os.system(data)  # VULN PY103 http-file
    return web.Response(text="ok")


async def h_content(request):
    chunk = await request.content.read(1024)
    os.system(chunk)  # VULN PY103 http-body
    return web.Response(text="ok")


async def h_inline(request):
    os.system("ls " + request.query["dir"])  # VULN PY103 http-query:dir
    return web.Response(text="ok")


async def h_boolop(request):
    cmd = request.query.get("cmd") or "true"
    os.system(cmd)  # VULN PY103 http-query:cmd
    return web.Response(text="ok")


async def h_forward(request):
    return run_job(request.cookies.get("job"))


def run_job(cmd):
    os.system(cmd)  # VULN PY103 http-cookie:job
    return web.Response(text="ran")


async def h_alias(request):
    req = request
    os.system(req.query["alias"])  # VULN PY103 http-query:alias
    return web.Response(text="ok")


async def h_subprocess(request):
    cmd = request.query.get("cmd")
    subprocess.run(cmd, shell=True)  # VULN PY106 http-query:cmd
    return web.Response(text="ok")


async def h_typed_helper_caller(request):
    return await typed_helper(request)


async def typed_helper(request: web.Request):
    os.system(request.query["host"])  # VULN PY103 http-query:host
    return web.Response(text="ok")


class ItemView(web.View):
    async def get(self):
        item = self.request.query.get("item")
        os.system("show " + item)  # VULN PY103 http-query:item
        return web.Response(text="ok")

    async def post(self):
        data = await self.request.json()
        os.system(data["cmd"])  # VULN PY103 http-json:cmd
        return web.Response(text="ok")


class Server:
    async def handle_bound(self, request):
        key = request.query.get("key")
        os.system("lookup " + key)  # VULN PY103 http-query:key
        return web.Response(text="ok")

    def attach(self, app):
        app.router.add_get("/bound", self.handle_bound)


async def h_resource(request):
    rid = request.match_info["rid"]
    os.system("res " + rid)  # VULN PY103 http-path:rid
    return web.Response(text="ok")


async def h_route(request):
    arg = request.query.get("arg")
    os.system(arg)  # VULN PY103 http-query:arg
    return web.Response(text="ok")


async def h_web_get(request):
    arg = request.headers.get("X-Arg")
    os.system(arg)  # VULN PY103 http-header:X-Arg
    return web.Response(text="ok")


async def h_web_post(request):
    form = await request.post()
    os.system(form["arg"])  # VULN PY103 http-form:arg
    return web.Response(text="ok")


async def h_sub_ping(request):
    host = request.query.get("host")
    os.system("ping " + host)  # VULN PY103 http-query:host
    return web.Response(text="ok")


# ---- safe look-alikes -----------------------------------------------------------------------------

async def s_method(request):
    os.system("echo " + request.method)  # SAFE not-an-input-attribute
    return web.Response(text="ok")


async def s_app_state(request):
    cmd = request.app["maintenance_cmd"]
    os.system(cmd)  # SAFE application-state
    return web.Response(text="ok")


async def s_int(request):
    n = int(request.query.get("n", "1"))
    os.system("sleep " + str(n))  # SAFE int-coerced
    return web.Response(text="ok")


async def s_quoted(request):
    q = shlex.quote(request.query.get("q", ""))
    os.system("grep " + q)  # SAFE shlex-quoted
    return web.Response(text="ok")


async def s_inline_quote(request):
    os.system("grep " + shlex.quote(request.query.get("q", "")))  # SAFE inline-shlex
    return web.Response(text="ok")


async def s_inline_int(request):
    os.system("sleep " + str(int(request.headers.get("X-Delay", "1"))))  # SAFE inline-int
    return web.Response(text="ok")


async def s_constant(request):
    os.system("echo static")  # SAFE constant
    return web.Response(text="ok")


async def s_reflect_only(request):
    sid = request.cookies.get("sid")
    return web.Response(text="sid=" + sid)


async def s_unregistered(request):
    # nothing registers this function and it is not annotated: no handler context
    os.system(request.query["host"])  # SAFE no-handler-context
    return web.Response(text="ok")


async def s_digits_only(request):
    n = request.match_info["n"]
    os.system("n " + n)  # SAFE digits-only-route-variable
    return web.Response(text="ok")


async def s_client_response(session, url):
    async with session.get(url) as resp:
        data = await resp.json()
        os.system(data["cmd"])  # SAFE client-response
    return data


def s_local_request(url):
    request = {"query": {"host": url}}
    os.system("ping " + request["query"]["host"])  # SAFE local-variable-named-request
    return request


# ---- registration -----------------------------------------------------------------------------------

def make_app():
    app = web.Application()
    app.add_routes(routes)
    app.router.add_get("/query", h_query)
    app.router.add_get("/query-item", h_query_item)
    app.router.add_get("/match/{name}", h_match_info)
    app.router.add_get("/match-get/{name}", h_match_info_get)
    app.router.add_post("/post", h_post)
    app.router.add_post("/json", h_json)
    app.router.add_post("/text", h_text)
    app.router.add_post("/read", h_read)
    app.router.add_get("/headers", h_headers)
    app.router.add_get("/cookies", h_cookies)
    app.router.add_get("/rel-url", h_rel_url)
    app.router.add_post("/multipart", h_multipart)
    app.router.add_post("/content", h_content)
    app.router.add_get("/inline", h_inline)
    app.router.add_get("/boolop", h_boolop)
    app.router.add_get("/forward", h_forward)
    app.router.add_get("/alias", h_alias)
    app.router.add_get("/subprocess", h_subprocess)
    app.router.add_get("/typed", h_typed_helper_caller)
    app.router.add_view("/items", ItemView)
    app.router.add_route("GET", "/route", h_route)
    resource = app.router.add_resource("/res/{rid}")
    resource.add_route("GET", h_resource)
    app.add_routes([web.get("/web-get", h_web_get), web.post("/web-post", h_web_post)])
    app.router.add_get("/safe/method", s_method)
    app.router.add_get("/safe/app-state", s_app_state)
    app.router.add_get("/safe/int", s_int)
    app.router.add_get("/safe/quoted", s_quoted)
    app.router.add_get("/safe/inline-quote", s_inline_quote)
    app.router.add_get("/safe/inline-int", s_inline_int)
    app.router.add_get("/safe/constant", s_constant)
    app.router.add_get("/safe/reflect", s_reflect_only)
    app.router.add_get(r"/safe/n/{n:\d+}", s_digits_only)
    Server().attach(app)
    sub = web.Application()
    sub.router.add_get("/ping", h_sub_ping)
    app.add_subapp("/sub", sub)
    return app
