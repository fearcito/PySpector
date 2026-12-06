import os

from aiohttp import web

routes = web.RouteTableDef()


@routes.post("/run")
async def run_job(request):
    body = await request.json()
    priority = body.get("priority", 1)
    job = body["job"]
    os.system("echo run " + job + " at " + str(priority))
    return web.json_response({"ok": True})


@routes.get(r"/items/{item_id:\d+}")
async def get_item(request):
    return web.json_response({"id": request.match_info["item_id"]})
