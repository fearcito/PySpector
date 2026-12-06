"""Fixture: the same shapes as cmd_single, but every sink is safe or never reachable with a payload."""
import os
import shlex
import subprocess
from typing import Literal

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="safe_variants")


class Job(BaseModel):
    target: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/quoted")
def quoted(host: str):
    os.system("echo ping " + shlex.quote(host))                    # SANITIZED
    return {"ok": True}


@app.get("/argv")
def argv(host: str):
    subprocess.run(["echo", "ping", host])                         # ARGV
    return {"ok": True}


@app.get("/choice")
def choice(mode: Literal["fast", "slow"]):
    os.system("echo mode " + mode)                                 # ALLOWLIST
    return {"ok": True}


@app.get("/number")
def number(count: int):
    os.system("echo count %d" % count)                             # TYPED
    return {"ok": True}


@app.post("/jobs")
def jobs(job: Job):
    os.system("echo job " + shlex.quote(job.target))               # SANITIZED BODY
    return {"ok": True}


@app.get("/broken")
def broken(host: str):
    os.system("true")                                              # HARDCODED
    return JSONResponse({"error": "failed for " + host}, status_code=500)


@app.get("/debug")
def debug(host: str, x_debug: str = Header(None)):
    if x_debug == "yes":
        os.system("echo debug " + host)                            # UNREACHED
    return {"ok": True}
