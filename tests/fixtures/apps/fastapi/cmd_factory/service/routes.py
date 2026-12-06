import os
from typing import Optional

from fastapi import APIRouter, Depends, FastAPI, Query


def get_settings():
    return {"tool": "echo"}


def register_routes(app: FastAPI) -> None:
    router = APIRouter(prefix="/svc")

    @router.get("/ping")
    async def ping(host: str, settings: dict = Depends(get_settings)):
        os.system("echo " + settings["tool"] + " " + host)
        return {"ok": True}

    @router.post("/jobs")
    def jobs(target: str = Query(...), kind: str = "scan"):
        os.system("echo job " + target)
        return {"ok": True}

    app.include_router(router, prefix="/v2")
