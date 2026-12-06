import os

from aiohttp import web

routes = web.RouteTableDef()


@routes.get("/")
async def index(request):
    return web.Response(text="shop")


@routes.get("/health")
async def health(request):
    return web.Response(text="up")


@routes.get("/search")
async def search(request):
    term = request.query.get("q", "")
    os.system("echo searching " + term)
    return web.json_response({"results": []})
