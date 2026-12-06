"""Fixture: the application only exists inside main() (no module-level app, no factory returning it)."""
import argparse
import os

from aiohttp import web


async def index(request):
    return web.Response(text="main app")


async def run(request):
    cmd = request.query.get("name", "world")
    os.system("echo hello " + cmd)
    return web.Response(text="ran")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=7002)
    args = parser.parse_args()
    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/run", run)
    web.run_app(app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
