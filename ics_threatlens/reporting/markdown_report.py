"""Markdown report generation."""

from __future__ import annotations

from datetime import datetime

from ics_threatlens.models import AdvisoryMatch, ParsedAdvisory, Report


def render_markdown(report: Report) -> str:
    """Render a local Markdown situational awareness report."""
    total = len(report.assets)
    unaffected = report.unaffected_asset_count
    lines = [
        "# ICS-ThreatLens Situational Awareness Report",
        "",
        f"Generated: {datetime.now().isoformat(timespec='seconds')}",
        f"Advisories Analyzed: {len(report.advisories)}",
        f"Assets in Inventory: {total}",
        f"Matches Found: {len(report.matches)}",
        f"Assets With No Current Advisories: {unaffected} of {total}",
        "",
        "> Analyst review required. This report supports triage and does not replace vendor guidance or engineering validation.",
        "",
        "## Prioritized Findings",
        "",
    ]
    if not report.matches:
        lines.extend(["No matching local assets were identified.", ""])
    else:
        for index, match in enumerate(report.matches, start=1):
            lines.extend(render_match(index, match))

    unmatched = report.unmatched_advisories
    if unmatched:
        lines.extend([
            f"## Advisories With No Inventory Match ({len(unmatched)})",
            "",
        ])
        for advisory in unmatched:
            lines.append(
                f"- {advisory.advisory_id} ({advisory.vendor} {advisory.product_family},"
                f" CVSS {advisory.cvss_score}) — No matching assets in inventory"
            )
        lines.append("")

    return "\n".join(lines)


def render_match(index: int, match: AdvisoryMatch) -> list[str]:
    """Render one prioritized finding."""
    advisory = match.advisory
    asset = match.asset
    actions = "\n".join(f"- {action}" for action in advisory.recommended_actions)
    mitre = ", ".join(advisory.mitre_attack_ics) if advisory.mitre_attack_ics else "Not mapped"
    cves = ", ".join(advisory.cve_ids) if advisory.cve_ids else "Not listed"

    fw = advisory.firmware_range
    firmware_line = _firmware_version_line(fw.vulnerable_below, fw.fixed_in)

    source_line = _source_line(advisory)

    result = [
        f"### Priority {index}: {advisory.advisory_id}",
        "",
        f"- Asset: {asset.asset_id}",
        f"- Vendor/Product: {asset.vendor} {asset.product_family}",
        f"- Model/Firmware: {asset.model} / {asset.firmware_version}",
        f"- Location: {asset.location}",
        f"- Network Zone: {asset.network_zone}",
        f"- Criticality: {asset.criticality.upper()}",
        f"- CVSS: {advisory.cvss_score}",
        f"- Priority Score: {match.priority.value:.1f}",
        f"- CVEs: {cves}",
        f"- MITRE ATT&CK ICS: {mitre}",
    ]
    if firmware_line:
        result.append(firmware_line)
    if source_line:
        result.extend(source_line)
    result.extend([
        "",
        f"Summary: {advisory.plain_language_summary}",
        "",
        "Recommended Actions:",
        actions or "- Review vendor advisory.",
        "",
    ])
    return result


def _firmware_version_line(vulnerable_below: str | None, fixed_in: str | None) -> str:
    """Return a firmware version range line, or empty string when no data."""
    if not vulnerable_below and not fixed_in:
        return ""
    vb = vulnerable_below or "Unknown"
    fi = fixed_in or "Unknown"
    return f"- Vulnerable Below: {vb} | Fixed In: {fi}"


def _source_line(advisory: ParsedAdvisory) -> list[str]:
    """Return publish date and source URL lines."""
    lines = []
    if advisory.publish_date:
        lines.append(f"- Published: {advisory.publish_date}")
    url = advisory.source_url
    if url:
        lines.append(f"- Source: {url}")
    return lines
