import os

from aiohttp import web


async def ping(request):
    host = request.query["host"]
    os.system("echo ping " + host)
    return web.Response(text="pong")


def build_tools() -> web.Application:
    tools = web.Application()
    tools.router.add_get("/ping", ping)
    return tools
