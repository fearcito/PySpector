"""Fixture (static analysis only): every kind of handler input FastAPI understands."""
from __future__ import annotations

import enum
import os
from datetime import datetime
from typing import Annotated, Any, Dict, List, Literal, Optional
from uuid import UUID

from fastapi import Body, Cookie, Depends, FastAPI, File, Form, Header, Path, Query, Request, UploadFile
from pydantic import BaseModel, Field

app = FastAPI()


class Color(str, enum.Enum):
    red = "red"
    blue = "blue"


class Address(BaseModel):
    street: str
    city: str = "Town"


class Profile(BaseModel):
    name: str = Field(..., min_length=3, max_length=20)
    age: int = Field(18, ge=0)
    score: float = Field(..., ge=5)
    color: Color
    kind: Literal["a", "b"]
    address: Address
    tags: List[str]
    contacts: List[Address] = []
    extra: Dict[str, Any] = {}
    handle: Optional[str]
    when: datetime
    uid: UUID


class CommonParams:
    def __init__(self, q: Optional[str] = None, skip: int = 0, limit: int = 100):
        self.q = q


def paginate(page: int = 1, per_page: int = Query(20, le=100)):
    return page


@app.get("/search")
def search(q: Annotated[str, Query(min_length=3)], limit: Annotated[int, Query(le=50)] = 10,
           tag: List[str] = Query(default=[]), user_agent: Annotated[Optional[str], Header()] = None,
           session_id: str = Cookie(None), x_token: str = Header(...), page: int = Query(1, alias="p")):
    os.system("echo " + q)


@app.get("/items/{item_id}")
def item(item_id: Annotated[int, Path(ge=1)], color: Color, mode: Literal["x", "y"] = "x"):
    os.system("echo " + str(item_id))


@app.get("/greet/{word}")
def greet(word: str):
    os.system("echo " + word)


@app.get("/by-color/{color}")
def by_color(color: Color):
    os.system("echo " + color.value)


@app.post("/profiles")
def create_profile(profile: Profile):
    os.system("echo " + profile.name)


@app.put("/embed")
def embed(profile: Profile = Body(embed=True), note: str = Body(...), draft: bool = Body(False)):
    os.system("echo " + note)


@app.post("/scalar")
def scalar(text: str = Body(...)):
    os.system("echo " + text)


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...), remember: bool = Form(False)):
    os.system("echo " + username)


@app.post("/upload")
async def upload(file: UploadFile, description: str = Form(...), more: List[UploadFile] = File(default=[])):
    os.system("echo " + description)


@app.post("/raw")
async def raw(request: Request):
    body = await request.body()
    os.system(body.decode())


@app.post("/dictbody")
def dictbody(payload: dict = Body(...)):
    os.system("echo " + payload["cmd"])


@app.get("/req")
async def req(request: Request):
    a = request.query_params.get("a")
    b = request.headers["x-b"]
    c = request.cookies.get("c")
    os.system("echo %s %s %s" % (a, b, c))


@app.post("/form-req")
async def form_req(request: Request):
    form = await request.form()
    os.system("echo " + form["name"])


@app.get("/dep")
def dep(commons: CommonParams = Depends(), more=Depends(paginate)):
    os.system("echo " + str(commons.q))


def helper(request: Request):
    return request.query_params.get("hq")


@app.get("/helper")
async def uses_helper(request: Request):
    os.system("echo " + helper(request))
