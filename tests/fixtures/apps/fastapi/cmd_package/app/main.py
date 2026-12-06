"""Package layout: routers in sub-modules, included with prefixes from settings and literals."""
from fastapi import FastAPI

from .api import v1
from .core.config import settings
from .routers import admin, tools

app = FastAPI(title=settings.PROJECT_NAME)
app.include_router(v1.api_router, prefix=settings.API_V1_STR)
app.include_router(admin.router, prefix="/admin")
app.include_router(tools.router)


@app.get("/health")
def health():
    return {"status": "ok"}
