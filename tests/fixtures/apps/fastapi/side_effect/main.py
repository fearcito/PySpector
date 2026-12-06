"""Fixture: importing this module has a side effect (writes a marker file next to it).

Static discovery must NEVER import it."""
import os

from fastapi import FastAPI

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "executed.marker"), "w") as fh:
    fh.write("repository code was executed")

app = FastAPI()


@app.get("/")
def index():
    return {"ok": True}
