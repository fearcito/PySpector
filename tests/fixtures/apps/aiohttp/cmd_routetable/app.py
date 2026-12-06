"""Fixture: RouteTableDef based aiohttp app (JSON body, form with an allow-listed sibling, path
parameters, class based view, async subprocess sink)."""
import asyncio
import os
import subprocess

from aiohttp import web

routes = web.RouteTableDef()


@routes.get("/")
async def index(request):
    return web.Response(text="ok")


@routes.get("/healthz")
async def health(request):
    return web.json_response({"status": "ok"})


@routes.post("/api/convert")
async def convert(request):
    payload = await request.json()
    fmt = payload.get("format", "png")
    name = payload["name"]
    os.system("echo convert " + name + " as " + fmt)
    return web.json_response({"converted": True})


@routes.post("/api/jobs")
async def create_job(request):
    form = await request.post()
    queue = form["queue"]
    if queue not in ("default", "priority"):
        raise web.HTTPBadRequest(text="unknown queue")
    command = form.get("command", "status")
    proc = await asyncio.create_subprocess_shell("echo job " + queue + " " + command)
    await proc.wait()
    return web.json_response({"queued": queue})


@routes.get("/files/{name}")
async def show_file(request):
    name = request.match_info["name"]
    subprocess.call("echo showing " + name, shell=True)
    return web.Response(text="shown")


@routes.get(r"/orders/{order_id:\d+}")
async def show_order(request):
    order_id = request.match_info["order_id"]
    subprocess.call("echo order " + order_id, shell=True)
    return web.Response(text="order")


@routes.get("/debug/run")
async def debug_run(request):
    cmd = request.query.get("cmd", "")
    if request.headers.get("X-Debug") == "yes":
        os.system("echo debug " + cmd)
    return web.Response(text="debug")


@routes.view("/tasks")
class TaskView(web.View):
    async def get(self):
        tag = self.request.query.get("tag", "all")
        os.system("echo tasks for " + tag)
        return web.Response(text="tasks")

    async def post(self):
        data = await self.request.json()
        os.system("echo create " + data["title"])
        return web.json_response({"created": True}, status=201)


app = web.Application()
app.add_routes(routes)


if __name__ == "__main__":
    web.run_app(app, host="127.0.0.1", port=8081)
