"""SQLite storage for CERT-In vulnerability advisories."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Iterator, Optional

DB_PATH = os.environ.get("CERT_IN_WATCH_DB", os.path.join(os.getcwd(), "cert_in_watch.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories (
    code            TEXT PRIMARY KEY,      -- e.g. CIVN-2026-0410
    title           TEXT NOT NULL,
    url             TEXT NOT NULL,
    issue_date      TEXT,                  -- as published, e.g. "August 14, 2026"
    severity        TEXT,                  -- CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN
    software_affected TEXT,                -- newline-separated
    overview        TEXT,
    cve_ids         TEXT,                  -- comma-separated
    first_seen_at   TEXT NOT NULL,          -- ISO timestamp, when we first stored it
    notified        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_advisories_severity ON advisories(severity);
CREATE INDEX IF NOT EXISTS idx_advisories_first_seen ON advisories(first_seen_at);
"""


@dataclass
class Advisory:
    code: str
    title: str
    url: str
    issue_date: Optional[str] = None
    severity: Optional[str] = None
    software_affected: Optional[str] = None
    overview: Optional[str] = None
    cve_ids: Optional[str] = None
    first_seen_at: Optional[str] = None
    notified: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)


def upsert_advisory(adv: Advisory) -> bool:
    """Insert a new advisory. Returns True if it was newly inserted
    (i.e. not seen before), False if it already existed (dedupe)."""
    with get_conn() as conn:
        existing = conn.execute(
            "SELECT code FROM advisories WHERE code = ?", (adv.code,)
        ).fetchone()
        if existing:
            return False
        adv.first_seen_at = adv.first_seen_at or datetime.utcnow().isoformat()
        conn.execute(
            """INSERT INTO advisories
               (code, title, url, issue_date, severity, software_affected,
                overview, cve_ids, first_seen_at, notified)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                adv.code,
                adv.title,
                adv.url,
                adv.issue_date,
                adv.severity,
                adv.software_affected,
                adv.overview,
                adv.cve_ids,
                adv.first_seen_at,
                adv.notified,
            ),
        )
        return True


def list_advisories(
    limit: int = 20,
    severity: Optional[str] = None,
    software_contains: Optional[str] = None,
) -> list[dict]:
    query = "SELECT * FROM advisories WHERE 1=1"
    params: list = []
    if severity:
        query += " AND UPPER(severity) = ?"
        params.append(severity.upper())
    if software_contains:
        query += " AND (LOWER(software_affected) LIKE ? OR LOWER(title) LIKE ?)"
        needle = f"%{software_contains.lower()}%"
        params.extend([needle, needle])
    query += " ORDER BY code DESC LIMIT ?"
    params.append(limit)
    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def get_advisory(code: str) -> Optional[dict]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM advisories WHERE code = ?", (code,)).fetchone()
        return dict(row) if row else None


def unnotified_advisories() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM advisories WHERE notified = 0 ORDER BY code ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def mark_notified(code: str) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE advisories SET notified = 1 WHERE code = ?", (code,))


def counts_by_severity() -> dict:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT severity, COUNT(*) as n FROM advisories GROUP BY severity"
        ).fetchall()
        return {r["severity"] or "UNKNOWN": r["n"] for r in rows}
