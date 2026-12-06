"""aiohttp regression fixture for the Rust core (scanned as text/AST only).

One dangerous statement per handler; do not reflow (the regression test pins line numbers).
"""
import logging
import os
import pickle
import subprocess

import aiohttp
from aiohttp import web

routes = web.RouteTableDef()


@routes.get("/ping")
async def ping(request):
    host = request.query.get("host")
    os.system("ping -c 1 " + host)
    return web.Response(text="ok")


@routes.post("/run")
async def run_cmd(request):
    form = await request.post()
    cmd = form.get("cmd")
    subprocess.run(cmd, shell=True)
    return web.Response(text="done")


@routes.get("/items/{item_id}")
async def item(request):
    item_id = request.match_info["item_id"]
    os.system("echo " + item_id)
    return web.Response(text=item_id)


@routes.post("/calc")
async def calc(request):
    payload = await request.json()
    return web.json_response({"v": eval(payload["expr"])})


@routes.view("/class")
class ClassView(web.View):
    async def get(self):
        host = self.request.query.get("host")
        os.system("ping " + host)
        return web.Response(text="ok")


async def fetch(request):
    url = request.query.get("url")
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as resp:
            return web.Response(text=await resp.text())


async def load(request):
    body = await request.read()
    return web.Response(text=str(pickle.loads(body)))


async def go(request):
    target = request.rel_url.query.get("next")
    raise web.HTTPFound(target)


async def audit(request):
    who = request.headers.get("X-User")
    logging.info("login by %s", who)
    return web.Response(text="logged")


async def cookie_cmd(request):
    value = request.cookies.get("job")
    os.system(value)
    return web.Response(text="ok")


async def explicit(request):
    cmd = request.get("cmd")
    os.system(cmd)
    return web.Response(text="ok")


def make_app():
    app = web.Application()
    app.add_routes(routes)
    app.router.add_get("/fetch", fetch)
    app.router.add_post("/load", load)
    app.router.add_route("GET", "/go", go)
    app.add_routes([web.get("/audit", audit), web.post("/cookie", cookie_cmd), web.get("/explicit", explicit)])
    return app
