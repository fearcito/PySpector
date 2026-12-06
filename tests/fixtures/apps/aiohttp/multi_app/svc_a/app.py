import os

from aiohttp import web


async def run(request):
    os.system("echo a " + request.query.get("x", ""))
    return web.Response(text="ok")


app = web.Application()
app.router.add_get("/run_a", run)
