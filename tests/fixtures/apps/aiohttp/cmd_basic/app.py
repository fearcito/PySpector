"""Fixture: the simplest vulnerable aiohttp app (command injection through a query parameter)."""
import os

from aiohttp import web


async def index(request):
    return web.Response(text="ok")


async def health(request):
    return web.Response(text="healthy")


async def ping(request):
    host = request.query.get("host", "localhost")
    os.system("echo checking " + host)
    return web.Response(text="pinged")


app = web.Application()
app.router.add_get("/", index)
app.router.add_get("/health", health)
app.router.add_get("/ping", ping)


if __name__ == "__main__":
    web.run_app(app, port=8080)
