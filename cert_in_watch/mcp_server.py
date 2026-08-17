"""MCP server for cert-in-watch.

Exposes CERT-In vulnerability advisories as MCP tools so any MCP-compatible
client (Claude Desktop, Claude Code, etc.) can query and act on them
directly in conversation — e.g. "any critical advisories affecting Chrome
this week?" or "check for new CERT-In advisories now".

Run directly (stdio transport, for Claude Desktop / local MCP clients):
    python -m cert_in_watch.mcp_server

Add to Claude Desktop's claude_desktop_config.json:
{
  "mcpServers": {
    "cert-in-watch": {
      "command": "python",
      "args": ["-m", "cert_in_watch.mcp_server"],
      "cwd": "/absolute/path/to/cert-in-watch"
    }
  }
}

Requires: pip install "mcp>=1.6,<2.0"  (pinned to the stable FastMCP API)
"""

from __future__ import annotations

from typing import Optional

from mcp.server.fastmcp import FastMCP

from . import db, scraper

mcp = FastMCP("cert-in-watch")


@mcp.tool()
def list_advisories(
    limit: int = 10,
    severity: Optional[str] = None,
    software: Optional[str] = None,
) -> list[dict]:
    """List stored CERT-In vulnerability advisories, newest first.

    Args:
        limit: max number of advisories to return (default 10, max 200)
        severity: optional filter - CRITICAL, HIGH, MEDIUM, or LOW
        software: optional substring filter on title / affected software
                  (e.g. "chrome", "wordpress")
    """
    db.init_db()
    limit = max(1, min(limit, 200))
    return db.list_advisories(limit=limit, severity=severity, software_contains=software)


@mcp.tool()
def get_advisory(code: str) -> dict:
    """Get full details for one CERT-In advisory by its code, e.g. CIVN-2026-0410."""
    db.init_db()
    row = db.get_advisory(code.strip().upper())
    if not row:
        return {"error": f"No stored advisory found for {code}. Try check_for_updates first."}
    return row


@mcp.tool()
def check_for_updates(year: Optional[int] = None, max_pages: int = 1) -> dict:
    """Scrape CERT-In's website right now for the latest advisories and
    store any new ones locally. Returns what's new since the last check.

    Args:
        year: advisory year to check (defaults to current year)
        max_pages: how many 20-item listing pages to scan (1 = newest 20)
    """
    db.init_db()
    scraped = scraper.poll_new(year=year, max_pages=max_pages)
    new_items = []
    for item in scraped:
        adv = db.Advisory(**item)
        if db.upsert_advisory(adv):
            new_items.append(item)
    return {
        "checked": len(scraped),
        "new_count": len(new_items),
        "new_advisories": new_items,
    }


@mcp.tool()
def threat_summary() -> dict:
    """Get a quick summary of stored advisories by severity level
    (CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN counts). Useful as a
    dashboard-style 'threat control' overview."""
    db.init_db()
    return db.counts_by_severity()


@mcp.tool()
def critical_advisories(limit: int = 10) -> list[dict]:
    """Shortcut: list only CRITICAL-severity advisories, newest first."""
    db.init_db()
    return db.list_advisories(limit=limit, severity="CRITICAL")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="CERT-In Watch MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="Transport type (stdio for local desktop, sse for remote/cloud connectors)",
    )
    parser.add_argument(
        "--sse",
        action="store_true",
        help="Shortcut to run with SSE transport",
    )
    args = parser.parse_args()
    transport = "sse" if args.sse else args.transport
    mcp.run(transport=transport)
