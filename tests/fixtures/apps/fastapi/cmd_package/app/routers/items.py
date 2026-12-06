import os
from typing import Optional

from fastapi import APIRouter, Depends

from ..deps import pagination
from ..models import Convert

router = APIRouter(prefix="/items")


@router.get("/")
def list_items(q: Optional[str] = None, page=Depends(pagination)):
    return {"q": q, "page": page}


@router.get("/{item_id}")
def read_item(item_id: int):
    return {"id": item_id}


@router.post("/{item_id}/convert")
def convert(item_id: int, body: Convert):
    os.system("echo convert " + body.source + " " + body.fmt)
    return {"ok": True}
