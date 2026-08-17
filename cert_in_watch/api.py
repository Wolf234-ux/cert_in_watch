"""FastAPI microservice exposing CERT-In advisories over REST.

Run:
    uvicorn cert_in_watch.api:app --host 0.0.0.0 --port 8787

Endpoints:
    GET  /health
    GET  /advisories?limit=20&severity=CRITICAL&software=chrome
    GET  /advisories/{code}
    POST /poll                 -> scrape latest, store new ones, return them
    GET  /stats                -> counts by severity
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

from . import db, scraper
from .mcp_server import mcp

DASHBOARD_HTML_PATH = Path(__file__).resolve().parent / "dashboard.html"

app = FastAPI(
    title="cert-in-watch",
    description="Open-source CERT-In vulnerability advisory watcher & Remote MCP server",
    version="0.1.0",
)

# Enable CORS for web-based MCP clients and cloud LLM integrations
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Remote MCP SSE connector endpoint at /mcp/sse
app.mount("/mcp", mcp.sse_app())


def _initial_scrape_if_empty() -> None:
    try:
        counts = db.counts_by_severity()
        if sum(counts.values()) == 0:
            scraped = scraper.poll_new(max_pages=1)
            for item in scraped:
                adv = db.Advisory(**item)
                db.upsert_advisory(adv)
    except Exception:
        pass


@app.on_event("startup")
def _startup() -> None:
    db.init_db()
    # Populate on fresh deploy in background thread if DB is empty
    threading.Thread(target=_initial_scrape_if_empty, daemon=True).start()


@app.get("/", response_class=HTMLResponse)
def dashboard() -> HTMLResponse:
    """Serve the visual cybersecurity dashboard."""
    if DASHBOARD_HTML_PATH.exists():
        return HTMLResponse(content=DASHBOARD_HTML_PATH.read_text(encoding="utf-8"))
    return HTMLResponse(content="<h1>CERT-In Watch API is running</h1><p>Visit <a href='/docs'>/docs</a> for API.</p>")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/advisories")
def advisories(
    limit: int = Query(20, ge=1, le=200),
    severity: Optional[str] = Query(None, description="CRITICAL/HIGH/MEDIUM/LOW"),
    software: Optional[str] = Query(None, description="Filter by affected software / title"),
) -> list[dict]:
    return db.list_advisories(limit=limit, severity=severity, software_contains=software)


@app.get("/advisories/{code}")
def advisory(code: str) -> dict:
    row = db.get_advisory(code)
    if not row:
        raise HTTPException(status_code=404, detail=f"No advisory {code} found")
    return row


@app.post("/poll")
def poll(year: Optional[int] = None, max_pages: int = 1) -> dict:
    """Scrape CERT-In for the latest advisories and store any new ones."""
    scraped = scraper.poll_new(year=year, max_pages=max_pages)
    new_items = []
    for item in scraped:
        adv = db.Advisory(**item)
        if db.upsert_advisory(adv):
            new_items.append(item)
    return {"scraped": len(scraped), "new": len(new_items), "new_advisories": new_items}


@app.get("/stats")
def stats() -> dict:
    return db.counts_by_severity()
