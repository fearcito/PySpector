import os

from aiohttp import web


async def run(request):
    os.system("echo b " + request.query.get("x", ""))
    return web.Response(text="ok")


app = web.Application()
app.router.add_get("/run_b", run)
