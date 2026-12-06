"""Application factory: public routes, a versioned API sub-application and an admin sub-application."""
from aiohttp import web

from .admin import create_admin_app
from .api import build_api
from .views import routes as public_routes


@web.middleware
async def error_middleware(request, handler):
    try:
        return await handler(request)
    except web.HTTPException:
        raise
    except Exception:
        return web.json_response({"error": "internal"}, status=500)


def create_app() -> web.Application:
    app = web.Application(middlewares=[error_middleware])
    app.add_routes(public_routes)
    app.add_subapp("/api/v1/", build_api())
    app.add_subapp("/admin", create_admin_app())
    return app
