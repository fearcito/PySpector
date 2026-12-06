import os

from fastapi import APIRouter, Depends

from ..deps import get_current_admin

router = APIRouter(dependencies=[Depends(get_current_admin)])


@router.post("/run")
def run(cmd: str):
    os.system("echo admin " + cmd)
    return {"ok": True}
