"""CISA RSS fetcher and full advisory pipeline with CSAF-first strategy."""

from __future__ import annotations

import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

try:
    import feedparser
except ImportError:
    feedparser = None  # type: ignore[assignment]

try:
    import httpx
except ImportError:
    httpx = None  # type: ignore[assignment]

from ics_threatlens.cache.advisory_store import AdvisoryStore
from ics_threatlens.models import FirmwareRange, ParsedAdvisory
from ics_threatlens.parser.base import AIParser
from ics_threatlens.parser.sanitizer import sanitize_advisory_text
from ics_threatlens.utils.error_handler import UserSafeError

CISA_ICS_ADVISORIES_URL = "https://www.cisa.gov/news-events/ics-advisories.xml"
CSAF_BASE_URL = "https://www.cisa.gov/sites/default/files/feeds/csaf/{advisory_id}.json"
_CISA_HTTP_DELAY = 1.0  # seconds between CISA GET requests


def fetch_cisa_rss() -> list[dict[str, str]]:
    """Fetch CISA ICS advisory RSS metadata with read-only GET requests."""
    if feedparser is None:
        raise UserSafeError("CISA fetch dependencies are not installed.")
    feed = feedparser.parse(CISA_ICS_ADVISORIES_URL)
    return [
        {"title": entry.get("title", ""), "link": entry.get("link", "")}
        for entry in feed.entries
    ]


def fetch_and_store_cisa_advisories(
    store: AdvisoryStore,
    parser: AIParser,
    audit_log_path: Path,
    max_fetch: int = 20,
) -> tuple[int, int]:
    """
    Full pipeline: RSS → CSAF JSON (or HTML fallback) → AI parser → SQLite.

    Returns (fetched_count, stored_count). Fetches at most max_fetch new advisories
    per run; already-cached advisory_ids are skipped without any HTTP call.
    """
    if feedparser is None or httpx is None:
        raise UserSafeError("CISA fetch dependencies are not installed.")

    feed = feedparser.parse(CISA_ICS_ADVISORIES_URL)
    fetched = 0
    stored = 0

    for entry in feed.entries:
        if fetched >= max_fetch:
            break

        link = entry.get("link", "")
        if not link:
            continue

        advisory_id = _advisory_id_from_url(link)
        if not advisory_id:
            continue

        if store.get_by_id(advisory_id) is not None:
            continue

        fetched += 1
        time.sleep(_CISA_HTTP_DELAY)

        try:
            advisory = _fetch_advisory(parser, audit_log_path, advisory_id, link)
            store.upsert(advisory)
            store.log_fetch(link, "ok", advisory_id)
            stored += 1
        except Exception as exc:  # noqa: BLE001
            store.log_fetch(link, "error", str(exc)[:200])

    store.prune_older_than_months(12)
    store.enforce_size_cap()
    return fetched, stored


def _fetch_advisory(
    parser: AIParser,
    audit_log_path: Path,
    advisory_id: str,
    html_url: str,
) -> ParsedAdvisory:
    """Try CSAF JSON first; fall back to HTML scraping + full AI parse."""
    csaf_url = CSAF_BASE_URL.format(advisory_id=advisory_id)
    csaf_response = httpx.get(csaf_url, timeout=15)

    if csaf_response.status_code == 200:
        try:
            csaf_data = csaf_response.json()
            partial = _extract_from_csaf(csaf_data)
            summary_text = _build_csaf_summary_prompt(partial)
            clean_text = sanitize_advisory_text(summary_text, audit_log_path, advisory_id)
            ai_advisory = parser.parse(clean_text, advisory_id)
            return _merge_csaf_with_ai(partial, ai_advisory)
        except Exception:  # noqa: BLE001
            pass

    time.sleep(_CISA_HTTP_DELAY)
    html_response = httpx.get(html_url, timeout=30, follow_redirects=True)
    if html_response.status_code >= 400:
        raise UserSafeError(f"HTTP {html_response.status_code} fetching {html_url}")
    plain_text = _strip_html(html_response.text)
    clean_text = sanitize_advisory_text(plain_text, audit_log_path, advisory_id)
    return parser.parse(clean_text, advisory_id)


def _extract_from_csaf(csaf: dict) -> dict:
    """Extract structured fields from a CSAF JSON document."""
    partial: dict = {}

    doc = csaf.get("document", {})
    partial["advisory_id"] = doc.get("tracking", {}).get("id", "")
    partial["publish_date"] = doc.get("tracking", {}).get("initial_release_date", "")[:10]
    partial["source_url"] = ""

    references = doc.get("references", [])
    for ref in references:
        if ref.get("category") == "self":
            partial["source_url"] = ref.get("url", "")
            break

    vulnerabilities = csaf.get("vulnerabilities", [])
    vuln = vulnerabilities[0] if vulnerabilities else {}

    cve_ids = []
    if vuln.get("cve"):
        cve_ids.append(vuln["cve"])
    partial["cve_ids"] = cve_ids

    cvss_score = 0.0
    cvss_vector = ""
    scores = vuln.get("scores", [])
    for score_entry in scores:
        cvss3 = score_entry.get("cvss_v3", {})
        if cvss3:
            cvss_score = float(cvss3.get("baseScore", 0.0))
            cvss_vector = cvss3.get("vectorString", "")
            break
    partial["cvss_score"] = cvss_score
    partial["cvss_vector"] = cvss_vector

    product_tree = csaf.get("product_tree", {})
    branches = product_tree.get("branches", [])
    vendor = ""
    product_family = ""
    affected_models: list[str] = []

    for branch in branches:
        if branch.get("category") == "vendor":
            vendor = branch.get("name", "")
            for sub in branch.get("branches", []):
                if sub.get("category") in ("product_family", "product_name"):
                    product_family = product_family or sub.get("name", "")
                for subsub in sub.get("branches", []):
                    name = subsub.get("name", "")
                    if name:
                        affected_models.append(name)

    partial["vendor"] = vendor
    partial["product_family"] = product_family
    partial["affected_models"] = affected_models

    remediation_text = ""
    remediations = vuln.get("remediations", [])
    for rem in remediations:
        if rem.get("category") in ("vendor_fix", "mitigation"):
            remediation_text = rem.get("details", "")
            break
    partial["remediation_text"] = remediation_text

    description = ""
    notes = vuln.get("notes", [])
    for note in notes:
        if note.get("category") == "description":
            description = note.get("text", "")
            break
    partial["description"] = description

    return partial


def _build_csaf_summary_prompt(partial: dict) -> str:
    """Build a short text for the AI to fill in plain_language_summary and MITRE mapping."""
    lines = [
        f"Advisory: {partial.get('advisory_id', '')}",
        f"Vendor: {partial.get('vendor', '')}",
        f"Product: {partial.get('product_family', '')}",
        f"CVEs: {', '.join(partial.get('cve_ids', []))}",
        f"CVSS: {partial.get('cvss_score', '')}",
        f"Description: {partial.get('description', '')}",
        f"Remediation: {partial.get('remediation_text', '')}",
    ]
    return "\n".join(lines)


def _merge_csaf_with_ai(partial: dict, ai_advisory: ParsedAdvisory) -> ParsedAdvisory:
    """Merge CSAF-extracted structured fields with AI-derived summary and MITRE mapping."""
    from ics_threatlens.models import FirmwareRange, ParsedAdvisory
    return ParsedAdvisory(
        advisory_id=partial.get("advisory_id") or ai_advisory.advisory_id,
        publish_date=partial.get("publish_date") or ai_advisory.publish_date,
        vendor=partial.get("vendor") or ai_advisory.vendor,
        product_family=partial.get("product_family") or ai_advisory.product_family,
        affected_models=partial.get("affected_models") or ai_advisory.affected_models,
        firmware_range=ai_advisory.firmware_range,
        cve_ids=partial.get("cve_ids") or ai_advisory.cve_ids,
        cvss_score=partial.get("cvss_score") or ai_advisory.cvss_score,
        cvss_vector=partial.get("cvss_vector") or ai_advisory.cvss_vector,
        attack_vector_summary=ai_advisory.attack_vector_summary,
        mitre_attack_ics=ai_advisory.mitre_attack_ics,
        recommended_actions=ai_advisory.recommended_actions,
        plain_language_summary=ai_advisory.plain_language_summary,
        source_url=partial.get("source_url") or ai_advisory.source_url,
    )


def _advisory_id_from_url(url: str) -> str:
    """Derive advisory_id slug from CISA advisory URL path."""
    path = urlparse(url).path.rstrip("/")
    return path.split("/")[-1] if path else ""


class _HTMLTextExtractor(HTMLParser):
    """Minimal HTML-to-text extractor using stdlib only."""

    _SKIP_TAGS = frozenset({"script", "style", "head", "noscript"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() in self._SKIP_TAGS:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            stripped = data.strip()
            if stripped:
                self._parts.append(stripped)

    def get_text(self) -> str:
        return " ".join(self._parts)


def _strip_html(html: str) -> str:
    """Strip HTML tags and return plain text. Used for HTML fallback path only."""
    extractor = _HTMLTextExtractor()
    extractor.feed(html)
    return extractor.get_text()
