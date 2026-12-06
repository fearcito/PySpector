"""Fixture: async application factory started by ``python -m aiohttp.web`` (Procfile)."""
import os
import sys

from aiohttp import web


async def on_startup(app):
    app["ready"] = True


async def index(request):
    return web.Response(text="factory app")


async def convert(request):
    data = await request.post()
    os.system("echo convert " + data["file_name"])
    return web.Response(text="converted")


async def init_func(argv):
    app = web.Application()
    app.on_startup.append(on_startup)
    app.router.add_get("/", index)
    app.router.add_post("/convert", convert)
    return app


if __name__ == "__main__":
    web.run_app(init_func(sys.argv[1:]), port=9000)
