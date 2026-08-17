"""Optional alert channel(s). Currently: Telegram bot.

Set env vars:
    TELEGRAM_BOT_TOKEN
    TELEGRAM_CHAT_ID

Usage:
    python -m cert_in_watch.notify   # sends any un-notified advisories, marks them notified
"""

from __future__ import annotations

import os

import requests

from . import db

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")


def format_message(adv: dict) -> str:
    sev = adv.get("severity") or "UNKNOWN"
    emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(sev, "⚪")
    lines = [
        f"{emoji} [{sev}] {adv['code']}",
        adv.get("title") or "",
        adv.get("issue_date") or "",
        adv["url"],
    ]
    return "\n".join(x for x in lines if x)


def send_telegram(text: str) -> bool:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        raise RuntimeError("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set")
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    resp = requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": text}, timeout=15)
    resp.raise_for_status()
    return True


def notify_unsent() -> int:
    db.init_db()
    pending = db.unnotified_advisories()
    sent = 0
    for adv in pending:
        try:
            send_telegram(format_message(adv))
            db.mark_notified(adv["code"])
            sent += 1
        except Exception as e:  # pragma: no cover
            print(f"[notify] failed for {adv['code']}: {e}")
    return sent


if __name__ == "__main__":
    n = notify_unsent()
    print(f"Sent {n} alert(s).")
