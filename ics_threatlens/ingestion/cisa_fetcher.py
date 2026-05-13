"""Optional CISA RSS fetcher for online mode."""

from __future__ import annotations

from ics_threatlens.utils.error_handler import UserSafeError

CISA_ICS_ADVISORIES_URL = "https://www.cisa.gov/news-events/ics-advisories.xml"


def fetch_cisa_rss() -> list[dict[str, str]]:
    """Fetch CISA ICS advisory RSS metadata with read-only GET requests."""
    try:
        import feedparser
    except ImportError as exc:
        raise UserSafeError("CISA fetch dependencies are not installed.") from exc
    feed = feedparser.parse(CISA_ICS_ADVISORIES_URL)
    return [
        {"title": entry.get("title", ""), "link": entry.get("link", "")}
        for entry in feed.entries
    ]
