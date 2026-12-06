"""Fixture: the request-input shapes the static analysis must understand."""
import json
import os

from aiohttp import web

routes = web.RouteTableDef()


def parse_limit(request):
    return int(request.query.get("limit", 10))


async def read_body(request):
    return await request.json()


@routes.get("/query")
async def query_inputs(request):
    page = int(request.query.get("page", "1"))
    term = request.query["term"]
    tags = request.query.getall("tag", [])
    mode = request.rel_url.query.get("mode")
    token = request.query.getone("token")
    if "debug" in request.query:
        page = 0
    return web.Response(text=term + mode + token + str(page) + str(tags))


@routes.post("/form")
async def form_inputs(request):
    data = await request.post()
    name = data["name"]
    note = data.get("note", "")
    upload = data["avatar"]
    content = upload.file.read()
    return web.Response(text=name + note + upload.filename + str(content))


@routes.post("/json")
async def json_inputs(request):
    body = await request.json()
    user = body["user"]
    uname = user["name"]
    age = body.get("age", 0)
    city = body.get("address", {}).get("city")
    return web.json_response({"n": uname, "a": age, "c": city})


@routes.post("/raw")
async def raw_inputs(request):
    text = await request.text()
    return web.Response(text=text)


@routes.post("/raw_json")
async def raw_json(request):
    payload = json.loads(await request.text())
    return web.Response(text=payload["cmd"])


@routes.get("/headers")
async def header_inputs(request):
    agent = request.headers.get("X-Agent", "")
    api_key = request.headers["X-Api-Key"]
    session = request.cookies.get("session")
    theme = request.cookies["theme"]
    return web.Response(text=agent + api_key + str(session) + theme)


@routes.get("/items/{item_id}/{slug:[a-z-]+}")
async def path_inputs(request):
    item = int(request.match_info["item_id"])
    slug = request.match_info.get("slug")
    return web.Response(text=str(item) + slug)


@routes.post("/multipart")
async def multipart_inputs(request):
    reader = await request.multipart()
    async for part in reader:
        if part.name == "title":
            title = await part.text()
        if part.name == "document":
            filename = part.filename
    return web.Response(text="ok")


@routes.get("/helpers")
async def helper_inputs(request):
    limit = parse_limit(request)
    data = await read_body(request)
    return web.Response(text=str(limit) + data["who"])


@routes.get("/choices")
async def choice_inputs(request):
    kind = request.query.get("kind", "")
    if kind not in ("scan", "full"):
        raise web.HTTPBadRequest(text="bad kind")
    target = request.query["target"]
    os.system("echo " + kind + target)
    return web.Response(text="ok")


@routes.get("/alias")
async def alias_inputs(request):
    req = request
    q = req.query
    first = q.get("first")
    return web.Response(text=first)


@routes.view("/view")
class InputView(web.View):
    async def get(self):
        value = self.request.query.get("value", "")
        return web.Response(text=value + self.helper())

    def helper(self):
        return self.request.headers["X-View"]


app = web.Application()
app.add_routes(routes)
