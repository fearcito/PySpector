"""Application factory: routes are registered by a function that receives the app."""
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .routes import register_routes


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.ready = True
    yield


def create_app() -> FastAPI:
    application = FastAPI(lifespan=lifespan)
    register_routes(application)

    @application.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return application
