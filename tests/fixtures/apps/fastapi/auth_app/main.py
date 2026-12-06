"""Fixture (static analysis only): authentication shapes."""
import os

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Security
from fastapi.security import APIKeyHeader, HTTPBearer, OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
optional_scheme = OAuth2PasswordBearer(tokenUrl="token", auto_error=False)
bearer = HTTPBearer()
api_key_header = APIKeyHeader(name="X-API-Key")


def get_current_user(token: str = Depends(oauth2_scheme)):
    return {"token": token}


def verify_api_key(key: str = Security(api_key_header)):
    return key


def get_optional_user(token=Depends(optional_scheme)):
    return token


def get_db():
    yield object()


app = FastAPI()


@app.get("/public")
def public(name: str):
    os.system("echo " + name)


@app.get("/me", dependencies=[Depends(get_current_user)])
def me(name: str):
    os.system("echo " + name)


@app.get("/me2")
def me2(name: str, user=Depends(get_current_user)):
    os.system("echo " + name)


@app.get("/bearer")
def bearer_route(name: str, creds=Depends(bearer)):
    os.system("echo " + name)


@app.get("/keyed", dependencies=[Security(verify_api_key)])
def keyed(name: str):
    os.system("echo " + name)


@app.get("/optional")
def optional(name: str, user=Depends(get_optional_user)):
    os.system("echo " + name)


@app.get("/db")
def with_db(name: str, db=Depends(get_db)):
    os.system("echo " + name)


@app.get("/manual")
def manual(name: str, request: Request):
    if not request.headers.get("authorization"):
        raise HTTPException(status_code=401, detail="no credentials")
    os.system("echo " + name)


secure = APIRouter(dependencies=[Depends(get_current_user)])


@secure.get("/x")
def secure_x(name: str):
    os.system("echo " + name)


app.include_router(secure, prefix="/secure")

admin_app = FastAPI(dependencies=[Depends(get_current_user)])


@admin_app.get("/stats")
def stats(name: str):
    os.system("echo " + name)


app.mount("/admin", admin_app)
