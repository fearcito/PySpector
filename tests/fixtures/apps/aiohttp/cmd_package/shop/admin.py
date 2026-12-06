import subprocess

from aiohttp import web


@web.middleware
async def require_admin(request, handler):
    if request.headers.get("Authorization") != "Bearer admin":
        raise web.HTTPUnauthorized()
    return await handler(request)


async def exec_cmd(request):
    data = await request.post()
    subprocess.run("echo admin " + data["cmd"], shell=True)
    return web.Response(text="done")


def create_admin_app() -> web.Application:
    admin = web.Application(middlewares=[require_admin])
    admin.router.add_post("/exec", exec_cmd)
    return admin
