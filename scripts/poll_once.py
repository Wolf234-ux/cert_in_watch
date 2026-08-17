#!/usr/bin/env python3
"""Run a single poll cycle: scrape latest CERT-In advisories, store new ones,
and (if configured) send Telegram alerts for them. Designed to be run on a
schedule (cron, systemd timer, or GitHub Actions)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cert_in_watch import db, scraper  # noqa: E402
from cert_in_watch.notify import notify_unsent, TELEGRAM_BOT_TOKEN  # noqa: E402


def main() -> None:
    db.init_db()
    scraped = scraper.poll_new(max_pages=1)
    new_count = 0
    for item in scraped:
        adv = db.Advisory(**item)
        if db.upsert_advisory(adv):
            new_count += 1
            print(f"[new] {item['severity']:<9} {item['code']}  {item['title']}")

    print(f"Checked {len(scraped)} advisories, {new_count} new.")

    if TELEGRAM_BOT_TOKEN:
        sent = notify_unsent()
        print(f"Sent {sent} Telegram alert(s).")
    else:
        print("TELEGRAM_BOT_TOKEN not set — skipping alerts.")


if __name__ == "__main__":
    main()
