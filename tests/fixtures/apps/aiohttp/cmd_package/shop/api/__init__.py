from aiohttp import web

from .routes import routes
from .tools import build_tools


def build_api() -> web.Application:
    api = web.Application()
    api.router.add_routes(routes)
    api.add_subapp("/tools", build_tools())
    return api
