"""HTTP API. Thin by design: validation here, logic in engine.py."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, config, engine

app = FastAPI(title="PhishLens", version=__version__,
              description="Phishing-link detection from the URL string alone, tuned for Indian bank / UPI / government lures.")
# the browser extension calls the local API from a chrome-extension:// origin
app.add_middleware(CORSMiddleware, allow_origin_regex=r"^(chrome|moz)-extension://.*$", allow_methods=["POST", "GET"], allow_headers=["*"])


class CheckIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000, description="A link, or a whole SMS / WhatsApp / e-mail message")


@app.get("/api/overview")
def overview():
    return engine.overview()


@app.post("/api/check")
def check(body: CheckIn):
    res = engine.check_text(body.text)
    if not res["n_links"]:
        raise HTTPException(422, "No link found in that text.")
    return res


@app.get("/api/report")
def report():
    return engine.report()


@app.get("/api/brands")
def brands():
    return engine.report()["brands"]


@app.get("/")
def index():
    return FileResponse(config.WEB / "index.html")


app.mount("/", StaticFiles(directory=config.WEB), name="web")
