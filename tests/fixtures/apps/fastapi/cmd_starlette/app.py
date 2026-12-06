"""Starlette route tables: Route / Mount / HTTPEndpoint, Request-object reads."""
import os

from starlette.applications import Starlette
from starlette.endpoints import HTTPEndpoint
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route


async def homepage(request):
    return PlainTextResponse("ok")


async def ping(request):
    host = request.query_params.get("host", "localhost")
    os.system("echo ping " + host)
    return JSONResponse({"ok": True})


async def lookup(request):
    name = request.path_params["name"]
    os.system("echo lookup " + name)
    return JSONResponse({"name": name})


class Tools(HTTPEndpoint):
    async def get(self, request):
        return PlainTextResponse("tools")

    async def post(self, request):
        data = await request.json()
        os.system("echo tool " + data["cmd"])
        return JSONResponse({"ok": True})


api_routes = [
    Route("/ping", ping),
    Route("/lookup/{name:path}", lookup),
    Route("/tools", Tools),
]

routes = [
    Route("/", homepage),
    Mount("/api", routes=api_routes),
]

app = Starlette(routes=routes)
