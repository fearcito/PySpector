from fastapi import APIRouter

from ..routers import items, tools

api_router = APIRouter()
api_router.include_router(tools.router)
api_router.include_router(items.router, prefix="/catalog")
