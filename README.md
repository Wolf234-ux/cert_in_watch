# cert-in-watch

Open-source watcher for [CERT-In](https://www.cert-in.org.in) (Indian Computer
Emergency Response Team) public **Vulnerability Notes**. CERT-In doesn't
publish an RSS feed, so this scrapes their site, stores advisories locally,
and exposes them two ways:

1. **Visual Web Dashboard** & **REST microservice** (FastAPI) — for human monitoring, dashboards, scripts, Slack/Discord bots.
2. **MCP server / connector** — so any MCP-compatible AI client (Claude
   Desktop, Claude Code, etc.) can query and act on threat data directly in
   conversation. This is the "threat control" layer — ask your assistant
   *"any critical CERT-In advisories on Chrome this week?"* and it calls the
   tool live.

Plus a Telegram alert channel and a GitHub Actions cron so it can run for
free with zero servers.

> 📖 **New to this project?** Read [**WHY_THIS_EXISTS.md**](WHY_THIS_EXISTS.md) for a plain-English explanation of why this tool was built and what problems it solves.

## Quick start

```bash
git clone <this-repo>
cd cert-in-watch
pip install -r requirements.txt
```

### 1. Run a manual poll (populates the local SQLite DB)

```bash
python scripts/poll_once.py
```

### 2. Run the REST microservice

```bash
uvicorn cert_in_watch.api:app --host 0.0.0.0 --port 8787
```

- `GET /health`
- `GET /advisories?limit=20&severity=CRITICAL&software=chrome`
- `GET /advisories/{code}` (e.g. `/advisories/CIVN-2026-0410`)
- `POST /poll` — scrape now, store new ones
- `GET /stats` — counts by severity

### 3. Run the MCP server

#### Option A: Local Stdio (for Claude Desktop on your PC)
```bash
python -m cert_in_watch.mcp_server
```
Add to your `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "cert-in-watch": {
      "command": "python",
      "args": ["-m", "cert_in_watch.mcp_server"],
      "cwd": "/absolute/path/to/cert-in-watch"
    }
  }
}
```

#### Option B: Remote MCP Connector (SSE URL for Cloud LLMs & Remote Clients)
When running the FastAPI server (`uvicorn cert_in_watch.api:app --port 8787`), the MCP SSE endpoint is served automatically at:
- **Local URL**: `http://localhost:8787/mcp/sse`
- **Public URL**: `https://<your-domain-or-tunnel>/mcp/sse`

Add to remote MCP clients (or Claude Desktop with URL support):
```json
{
  "mcpServers": {
    "cert-in-watch": {
      "url": "https://<your-domain>/mcp/sse"
    }
  }
}
```

#### Option C: Cloud LLM Actions (e.g., ChatGPT Custom GPTs / Claude Actions)
Use the auto-generated OpenAPI schema:
- **Schema URL**: `https://<your-domain>/openapi.json`

Restart Claude Desktop. You'll then have these tools available in chat:

| Tool | Purpose |
|---|---|
| `list_advisories` | List stored advisories, filterable by severity/software |
| `get_advisory` | Full details for one advisory code |
| `check_for_updates` | Scrape CERT-In right now for new advisories |
| `threat_summary` | Counts by severity — quick dashboard |
| `critical_advisories` | Shortcut for CRITICAL-only |

### 4. (Optional) Telegram alerts

```bash
export TELEGRAM_BOT_TOKEN=xxxx
export TELEGRAM_CHAT_ID=xxxx
python -m cert_in_watch.notify
```

### 5. (Optional) Free scheduled polling via GitHub Actions

`.github/workflows/poll.yml` runs every 3 hours, caches the SQLite DB
between runs, and sends Telegram alerts if the secrets are set. Just push
this repo to GitHub and add `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` as
repo secrets (or drop the alert step if you don't want it).

## Docker & Cloud Deployment

### 1. Run with Docker Compose (Recommended)
```bash
docker compose up -d
```
Visit `http://localhost:8787` for the visual dashboard and API.

### 2. Manual Docker Build & Run
```bash
docker build -t cert-in-watch .
docker run -d -p 8787:8787 -v $(pwd)/data:/data --name cert-in-watch cert-in-watch
```

### 3. Automated Push via GitHub Actions
Whenever you push to `main`, GitHub Actions automatically builds and publishes the container to GitHub Container Registry (`ghcr.io`):
```bash
docker pull ghcr.io/<your-github-username>/cert-in-watch:latest
```

## How the scraper works

CERT-In has no API/RSS. This hits their public JSP/servlet pages directly:

- List (paginated, 20/page): `s2cMainServlet?pageid=VLNLIST02&year=<YYYY>`
- Detail: `s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=<CODE>`

Parsing works off the rendered page **text** (not brittle CSS selectors), so
it's more resilient to markup tweaks — but if CERT-In does a full site
redesign, the regexes in `cert_in_watch/scraper.py` will need updating.
Please open a PR if that happens.

## Project layout

```
cert_in_watch/
  scraper.py      # CERT-In HTML scraping + parsing
  db.py           # SQLite storage, dedupe by advisory code
  api.py          # FastAPI microservice
  mcp_server.py   # MCP server (the "threat control" connector)
  notify.py       # Telegram alerting
scripts/
  poll_once.py    # one-shot poll, used by cron/GitHub Actions
```

## Contributing

PRs welcome — especially additional alert channels (Slack, Discord, email),
NVD/CVE enrichment, or a lightweight web dashboard. MIT licensed, use it
however you like.

## Disclaimer

Unofficial, community project. Not affiliated with CERT-In or the
Government of India. Always verify against the official source:
https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST
