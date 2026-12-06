from aiohttp import web


async def e_one(request):
    return web.Response(text="e1")


async def e_two(request):
    return web.Response(text="e2")


async def e_three(request):
    return web.Response(text="e3")


async def e_four(request):
    return web.Response(text="e4")


EXTRA_ROUTES = [web.get("/extra/one", e_one), web.post("/extra/two", e_two)]


def make_routes():
    return [web.get("/made/three", e_three)]


def setup_more(app):
    app.router.add_get("/more/four", e_four)
