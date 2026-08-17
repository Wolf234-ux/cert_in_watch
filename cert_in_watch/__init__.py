"""cert-in-watch: open-source CERT-In vulnerability advisory watcher.

Scrapes CERT-In (Indian Computer Emergency Response Team) public
Vulnerability Notes, stores them locally, and exposes them as:
  - a REST microservice (FastAPI)
  - an MCP server / connector (so any MCP-compatible AI client, e.g.
    Claude Desktop, can query and be alerted on threats)
"""

__version__ = "0.1.0"
