"""Fixture (static analysis only): authentication enforced by an application-wide HTTP middleware."""
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

app = FastAPI()


@app.middleware("http")
async def require_token(request: Request, call_next):
    if "authorization" not in request.headers:
        return JSONResponse({"detail": "unauthorized"}, status_code=401)
    return await call_next(request)


@app.get("/data")
def data(name: str):
    os.system("echo " + name)


open_app = FastAPI()


class Logging(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        return await call_next(request)


open_app.add_middleware(Logging)


@open_app.get("/data")
def open_data(name: str):
    os.system("echo " + name)
