from typing import Optional

from fastapi import Depends, HTTPException, Query
from fastapi.security import OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


async def get_current_admin(token: str = Depends(oauth2_scheme)):
    if token != "admin-token":
        raise HTTPException(status_code=403, detail="forbidden")
    return {"name": "admin"}


def pagination(page: int = 1, size: int = Query(10, le=100)):
    return {"page": page, "size": size}
