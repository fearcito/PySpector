"""Fixture: single-file FastAPI app, vulnerable command-injection routes taking the input from
different request locations (query, path, JSON model, header, JSON via Request)."""
import os
import subprocess
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

app = FastAPI(title="cmd_single")


class Job(BaseModel):
    job_type: str
    target: str
    priority: int = 1
    note: Optional[str] = None


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ping")
def ping(host: str, count: int = 1):
    os.system("echo ping " + host)
    return {"ok": True}


@app.get("/lookup/{name:path}")
async def lookup(name: str, verbose: bool = False):
    subprocess.run("echo lookup " + name, shell=True)
    return {"name": name}


@app.post("/api/jobs")
def create_job(job: Job):
    if job.job_type != "scan":
        raise HTTPException(status_code=400, detail="unsupported job type")
    os.system("echo scan " + job.target)
    return {"ok": True, "priority": job.priority}


@app.get("/tool")
def tool(x_tool: str = Header(...)):
    os.system("echo tool " + x_tool)
    return {"ok": True}


@app.post("/raw")
async def raw(request: Request):
    data = await request.json()
    cmd = data["cmd"]
    os.system("echo raw " + cmd)
    return {"ok": True}
