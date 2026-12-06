"""FastAPI / Starlette regression fixture for the Rust core (scanned as text/AST only).

One dangerous statement per handler; do not reflow (the regression test pins line numbers).
"""
import logging
import os
import pickle
import subprocess
from typing import Optional

import httpx
import yaml
from fastapi import APIRouter, Body, Cookie, Depends, FastAPI, Form, Header, Query, Request
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPBearer, OAuth2PasswordBearer
from pydantic import BaseModel
from starlette.applications import Starlette
from starlette.routing import Route

app = FastAPI()
router = APIRouter(prefix="/items", tags=["items"])
secure = APIRouter(prefix="/secure", dependencies=[Depends(HTTPBearer())])
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
logger = logging.getLogger(__name__)


class Job(BaseModel):
    name: str
    command: str
    url: Optional[str] = None
    retries: int = 3


async def get_current_user(token: str = Depends(oauth2_scheme)):
    return token


@app.get("/ping")
async def ping(host: str):
    os.system("ping -c 1 " + host)
    return {"ok": True}


@app.get("/search/{term}")
def search(term: str, limit: int = 10):
    os.system("grep " + term + " data.txt")
    return {"limit": limit}


@app.post("/jobs")
async def create_job(job: Job):
    subprocess.run(job.command, shell=True)
    return {"name": job.name}


@app.post("/hook")
async def hook(payload: dict = Body(...)):
    code = payload["code"]
    return {"result": eval(code)}


@app.get("/proxy")
async def proxy(url: str = Query(...)):
    async with httpx.AsyncClient() as client:
        resp = await client.get(url)
    return {"status": resp.status_code}


@app.get("/fetch")
def fetch(target: str):
    return {"body": httpx.get(target).text}


@app.get("/go")
def go(next_url: str = Query("/")):
    return RedirectResponse(next_url)


@app.get("/whoami")
def whoami(x_forwarded_for: str = Header(None)):
    logging.warning("client %s", x_forwarded_for)
    return {"ip": "ok"}


@app.get("/cookie")
def cookie_attr(theme: str = Cookie("light")):
    return {"theme": getattr(app, theme)}


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
    return {"user": User.objects.create(username=username, password=password)}


@router.get("/{item_id}")
async def read_item(item_id: str, q: Optional[str] = None):
    os.system("echo " + item_id)
    return {"q": q}


@router.post("/import")
async def import_items(blob: bytes = Body(...)):
    return {"data": pickle.loads(blob)}


@secure.get("/yaml")
async def secure_yaml(doc: str, user: str = Depends(get_current_user)):
    return {"doc": yaml.load(doc)}


@app.get("/private")
async def private(cmd: str, user: str = Depends(get_current_user)):
    os.system(cmd)
    return {"user": user}


@app.get("/safe/{n}")
def safe(n: int):
    return {"n": len(str(n))}


async def homepage(request: Request):
    target = request.query_params.get("next")
    return RedirectResponse(eval(target))


async def starlette_run(request: Request):
    data = await request.json()
    exec(data["cmd"])
    return RedirectResponse("/")


starlette_app = Starlette(routes=[Route("/star", homepage), Route("/star/run", starlette_run, methods=["POST"])])
app.include_router(router)
app.include_router(secure)
