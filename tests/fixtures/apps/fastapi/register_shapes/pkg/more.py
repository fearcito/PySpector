import os

from fastapi import APIRouter, FastAPI

alpha = APIRouter(prefix="/alpha")
beta = APIRouter(prefix="/beta")
for_loop_routers = (alpha, beta)


@alpha.get("/a")
def alpha_a(name: str):
    os.system("echo " + name)


@beta.get("/b")
def beta_b(name: str):
    os.system("echo " + name)


def attach(parent: FastAPI):
    parent.include_router(alpha, prefix="/attached")
