"""Fixture: importing this module has a side effect (writes a marker file next to it).

Static discovery must NEVER import it."""
import os

from aiohttp import web

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "executed.marker"), "w") as fh:
    fh.write("repository code was executed")


async def index(request):
    return web.Response(text="ok")


app = web.Application()
app.router.add_get("/", index)
