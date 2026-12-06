import os
import subprocess

from fastapi import APIRouter

router = APIRouter(prefix="/tools", tags=["tools"])


@router.get("/ping")
def ping(host: str):
    os.system("echo ping " + host)
    return {"ok": True}


@router.get("/files/{file_path:path}")
def files(file_path: str):
    subprocess.call("echo file " + file_path, shell=True)
    return {"path": file_path}
