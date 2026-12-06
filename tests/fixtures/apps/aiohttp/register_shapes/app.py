"""Fixture: every registration shape the discovery must resolve."""
import functools

from aiohttp import web

from extra import EXTRA_ROUTES, make_routes, setup_more


async def h_get(request):
    return web.Response(text="get")


async def h_post(request):
    return web.Response(text="post")


async def h_put(request):
    return web.Response(text="put")


async def h_patch(request):
    return web.Response(text="patch")


async def h_delete(request):
    return web.Response(text="delete")


async def h_route(request):
    return web.Response(text="route")


async def h_any(request):
    return web.Response(text="any")


async def h_res_get(request):
    return web.Response(text="res get")


async def h_res_post(request):
    return web.Response(text="res post")


async def h_l_get(request):
    return web.Response(text="l get")


async def h_l_post(request):
    return web.Response(text="l post")


async def h_l_put(request):
    return web.Response(text="l put")


async def h_l_del(request):
    return web.Response(text="l del")


async def h_a(request):
    return web.Response(text="a")


async def h_b(request):
    return web.Response(text="b")


async def h_partial(request, flag=False):
    return web.Response(text="partial")


async def h_wrapped(request):
    return web.Response(text="wrapped")


async def h_viewroute(request):
    return web.Response(text="x")


async def h_var(request):
    return web.Response(text="var")


async def h_var2(request):
    return web.Response(text="var2")


async def h_router_param(request):
    return web.Response(text="router param")


class Things(web.View):
    async def get(self):
        return web.Response(text="things get")

    async def post(self):
        return web.Response(text="things post")

    async def delete(self):
        return web.Response(text="things delete")


def wrap(route):
    return route


LOCAL_ROUTES = [web.get("/var/one", h_var)]
MORE_ROUTES = [web.post("/var/two", h_var2)]


def setup_router(router):
    router.add_get("/via-router", h_router_param)


app = web.Application()
app.router.add_get("/get", h_get)
app.router.add_post("/post", h_post)
app.router.add_put("/put", h_put)
app.router.add_patch("/patch", h_patch)
app.router.add_delete("/delete", h_delete)
app.router.add_route("GET", "/route", h_route)
app.router.add_route("*", "/any", h_any)
app.router.add_route("POST", "/things-post", Things)
app.router.add_view("/things", Things)
resource = app.router.add_resource("/res/{rid}")
resource.add_route("GET", h_res_get)
resource.add_route("POST", h_res_post)
app.add_routes([
    web.get("/l/get", h_l_get),
    web.post("/l/post", h_l_post),
    web.route("PUT", "/l/put", h_l_put),
    web.view("/l/things", Things),
    web.delete("/l/del", h_l_del),
])
app.add_routes(LOCAL_ROUTES + MORE_ROUTES)
app.add_routes(EXTRA_ROUTES)
app.add_routes(make_routes())
for path, handler in (("/loop/a", h_a), ("/loop/b", h_b)):
    app.router.add_get(path, handler)
app.router.add_get("/partial", functools.partial(h_partial, flag=True))
wrap(app.router.add_get("/wrapped", h_wrapped))
setup_more(app)
setup_router(app.router)

if __name__ == "__main__":
    web.run_app(app)
