"""Scraper for CERT-In (https://www.cert-in.org.in) public Vulnerability Notes.

CERT-In does not publish an RSS/Atom feed, so this scrapes their public
HTML pages directly. Endpoints used (discovered from the live site, Aug 2026):

  List (per year, paginated in chunks of 20):
    https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02&year=<YYYY>
    https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02&year=<YYYY>&next=<offset>

  Detail (single advisory):
    https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=<CODE>

NOTE: This is a government site running an old JSP/servlet stack. Markup can
change without notice. Parsing here works off the *rendered text* of the
page (BeautifulSoup .get_text) with regexes, rather than brittle CSS
selectors, so it degrades gracefully if class names shuffle. If CERT-In
changes their page structure significantly, update the regexes below.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Optional

import requests
from bs4 import BeautifulSoup

BASE = "https://www.cert-in.org.in"
LIST_URL = BASE + "/s2cMainServlet?pageid=VLNLIST02&year={year}"
LIST_URL_PAGED = BASE + "/s2cMainServlet?pageid=VLNLIST02&year={year}&next={offset}"
DETAIL_URL = BASE + "/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE={code}"

HEADERS = {
    "User-Agent": (
        "cert-in-watch/0.1 (open-source vulnerability monitor; "
        "+https://github.com/) requests"
    )
}

CODE_RE = re.compile(r"CIVN-\d{4}-\d{4}")
LIST_ENTRY_RE = re.compile(
    r"(CIVN-\d{4}-\d{4})[^\n]*\n+\s*\(([A-Za-z]+\.?\s+\d{1,2},?\s+\d{4})\)\s*\n+\s*([^\n]+)"
)
SEVERITY_RE = re.compile(
    r"Severity Rating:\s*(CRITICAL|HIGH|MEDIUM|LOW)", re.IGNORECASE
)
SOFTWARE_RE = re.compile(
    r"Software Affected\s*(.*?)\s*Overview", re.IGNORECASE | re.DOTALL
)
OVERVIEW_RE = re.compile(
    r"Overview\s*(.*?)\s*(?:Target Audience|Risk Assessment|Description)",
    re.IGNORECASE | re.DOTALL,
)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


@dataclass
class ListEntry:
    code: str
    date: str
    title: str
    url: str


def _get(url: str, timeout: int = 20, retries: int = 3) -> str:
    last_err = None
    for attempt in range(retries):
        try:
            resp = requests.get(url, headers=HEADERS, timeout=timeout)
            resp.raise_for_status()
            # CERT-In serves ISO-8859-1; let requests/bs4 sort out encoding.
            return resp.text
        except requests.RequestException as e:  # pragma: no cover
            last_err = e
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def _text(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    return soup.get_text("\n")


def fetch_year_list_page(year: int, offset: int = 0) -> list[ListEntry]:
    """Fetch one page (20 entries) of the vulnerability-notes list for a year."""
    url = LIST_URL.format(year=year) if offset == 0 else LIST_URL_PAGED.format(
        year=year, offset=offset
    )
    html = _get(url)
    text = _text(html)
    entries: list[ListEntry] = []
    for m in LIST_ENTRY_RE.finditer(text):
        code, date, title = m.group(1), m.group(2).strip(), m.group(3).strip()
        entries.append(
            ListEntry(code=code, date=date, title=title, url=DETAIL_URL.format(code=code))
        )
    return entries


def fetch_latest(year: int, max_pages: int = 1) -> list[ListEntry]:
    """Fetch the most recent advisories for a year, newest first.

    max_pages controls how many 20-item pages to pull (page 1 = newest 20).
    """
    all_entries: list[ListEntry] = []
    seen_codes: set[str] = set()
    for page in range(max_pages):
        offset = page * 20
        entries = fetch_year_list_page(year, offset)
        if not entries:
            break
        for e in entries:
            if e.code not in seen_codes:
                seen_codes.add(e.code)
                all_entries.append(e)
    return all_entries


def fetch_advisory_detail(code: str) -> dict:
    """Fetch and parse a single advisory's detail page."""
    if not CODE_RE.fullmatch(code):
        raise ValueError(f"Invalid advisory code: {code}")
    url = DETAIL_URL.format(code=code)
    html = _get(url)
    text = _text(html)

    severity_m = SEVERITY_RE.search(text)
    severity = severity_m.group(1).upper() if severity_m else "UNKNOWN"

    software_m = SOFTWARE_RE.search(text)
    software_affected = software_m.group(1).strip() if software_m else None

    overview_m = OVERVIEW_RE.search(text)
    overview = overview_m.group(1).strip() if overview_m else None

    cve_ids = sorted(set(CVE_RE.findall(text)))

    # Title: text between the code and "Original Issue Date" / "Severity Rating".
    title = None
    title_m = re.search(
        rf"{code}\s*\n*\s*(.+?)(?:Original Issue Date|Severity Rating)",
        text,
        re.DOTALL,
    )
    if title_m:
        title = re.sub(r"\s+", " ", title_m.group(1)).strip()

    return {
        "code": code,
        "url": url,
        "title": title,
        "severity": severity,
        "software_affected": software_affected,
        "overview": overview,
        "cve_ids": ",".join(cve_ids) if cve_ids else None,
    }


def poll_new(year: Optional[int] = None, max_pages: int = 1) -> list[dict]:
    """Scrape the latest list, fetch full detail for each, and return
    fully-parsed advisory dicts (does not touch the DB - caller decides
    what to persist, e.g. via cert_in_watch.db.upsert_advisory)."""
    from datetime import date as _date

    year = year or _date.today().year
    entries = fetch_latest(year, max_pages=max_pages)
    results = []
    for e in entries:
        try:
            detail = fetch_advisory_detail(e.code)
        except Exception:
            detail = {}
        merged = {
            "code": e.code,
            "title": e.title or detail.get("title"),
            "url": e.url,
            "issue_date": e.date,
            "severity": detail.get("severity", "UNKNOWN"),
            "software_affected": detail.get("software_affected"),
            "overview": detail.get("overview"),
            "cve_ids": detail.get("cve_ids"),
        }
        results.append(merged)
    return results
