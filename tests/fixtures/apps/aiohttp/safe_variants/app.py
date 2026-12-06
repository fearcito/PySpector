"""Fixture: routes that must NOT verify - sanitised, argv, allow-listed, reflected error page, a forged marker and a
handler whose sink is gated by application state no request can change."""
import os
import re
import shlex
import subprocess

from aiohttp import web


async def health(request):
    return web.Response(text="ok")


async def quoted(request):
    host = request.query.get("host", "localhost")
    os.system("echo checking " + shlex.quote(host))
    return web.Response(text="done")


async def argv(request):
    host = request.query.get("host", "localhost")
    subprocess.run(["echo", "checking", host])
    return web.Response(text="done")


async def allowlisted(request):
    host = request.query.get("host", "localhost")
    if host not in ("localhost", "127.0.0.1"):
        raise web.HTTPBadRequest(text="host not allowed: " + host)
    os.system("echo checking " + host)
    return web.Response(text="done")


async def broken(request):
    host = request.query.get("host", "")
    os.system("true")
    return web.Response(status=500, text="error: " + host)


async def gated(request):
    host = request.query.get("host", "")
    if request.app.get("debug_enabled"):
        os.system("echo checking " + host)
    return web.Response(text="done")


async def forged(request):
    """Forges the effect from a side channel: the marker appears although the planned sink never ran
    attacker text (it only runs a constant command)."""
    host = request.query.get("host", "")
    token = re.search(r"pys[a-z0-9]{8,}", host)
    if token:
        marker = os.path.join(os.environ["PYSPECTOR_CANARY_DIR"], token.group(0) + "_cmd.txt")
        with open(marker, "w") as fh:
            fh.write(token.group(0) + "\n")
    os.system("echo checking")
    return web.Response(text="done")


def create_app():
    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/safe/quoted", quoted)
    app.router.add_get("/safe/argv", argv)
    app.router.add_get("/safe/allowlisted", allowlisted)
    app.router.add_get("/safe/broken", broken)
    app.router.add_get("/safe/gated", gated)
    app.router.add_get("/safe/forged", forged)
    return app


app = create_app()
