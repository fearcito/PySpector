"""Fixture (static analysis only): the different ways routes get registered and composed."""
import os

from fastapi import APIRouter, FastAPI
from starlette.responses import PlainTextResponse
from starlette.staticfiles import StaticFiles

from pkg import more
from pkg.more import attach

app = FastAPI(openapi_url="/api/openapi.json")
sub = FastAPI()
shared = APIRouter()


def plain(name: str):
    os.system("echo " + name)


async def legacy(request):
    return PlainTextResponse("ok")


@app.api_route("/multi", methods=["GET", "POST"])
def multi(name: str):
    os.system("echo " + name)


@app.get("/stacked-a")
@app.get("/stacked-b")
def stacked(name: str):
    os.system("echo " + name)


@shared.delete("/shared")
def shared_route(name: str):
    os.system("echo " + name)


@sub.get("/inner")
def inner(name: str):
    os.system("echo " + name)


app.add_api_route("/added", plain, methods=["POST"])
app.router.add_api_route("/added-router", plain)
app.add_route("/legacy", legacy, methods=["POST"])
app.get("/call-form")(plain)
app.include_router(shared, prefix="/one")
app.include_router(shared, prefix="/two")
for r in (more.alpha, more.beta):
    app.include_router(r, prefix="/loop")
attach(app)
app.mount("/sub", sub)
app.mount("/static", StaticFiles(directory="static"), name="static")
