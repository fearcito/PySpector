"""Fixture: authentication hints (decorator, aiohttp_security checks, body guard, middlewares)."""
import os

from aiohttp import web
from aiohttp_security import check_authorized, check_permission

routes = web.RouteTableDef()


def login_required(handler):
    async def wrapper(request):
        if "user" not in request:
            raise web.HTTPUnauthorized()
        return await handler(request)
    return wrapper


@routes.get("/public")
async def public(request):
    return web.Response(text="public")


@routes.get("/profile")
@login_required
async def profile(request):
    return web.Response(text="profile")


@routes.get("/secure")
async def secure(request):
    await check_authorized(request)
    return web.Response(text="secure")


@routes.post("/admin/run")
async def admin_run(request):
    await check_permission(request, "admin")
    data = await request.post()
    os.system("echo " + data["cmd"])
    return web.Response(text="ok")


@routes.get("/manual")
async def manual(request):
    token = request.headers.get("Authorization")
    if not token:
        raise web.HTTPUnauthorized()
    return web.Response(text="manual")


@web.middleware
async def auth_middleware(request, handler):
    if not request.headers.get("Authorization"):
        raise web.HTTPForbidden()
    return await handler(request)


@web.middleware
async def mixed_guard(request, handler):
    if request.path.startswith("/audit/private") and not request.cookies.get("session"):
        raise web.HTTPUnauthorized()
    return await handler(request)


async def private_data(request):
    return web.Response(text="data")


async def audit_open(request):
    return web.Response(text="open")


private = web.Application(middlewares=[auth_middleware])
private.router.add_get("/data", private_data)

audit = web.Application()
audit.middlewares.append(mixed_guard)
audit.router.add_get("/open", audit_open)

app = web.Application()
app.add_routes(routes)
app.add_subapp("/private", private)
app.add_subapp("/audit", audit)
