"""Markdown report generation."""

from __future__ import annotations

from datetime import datetime

from ics_threatlens.models import AdvisoryMatch, Report


def render_markdown(report: Report) -> str:
    """Render a local Markdown situational awareness report."""
    lines = [
        "# ICS-ThreatLens Situational Awareness Report",
        "",
        f"Generated: {datetime.now().isoformat(timespec='seconds')}",
        f"Advisories Analyzed: {len(report.advisories)}",
        f"Assets in Inventory: {len(report.assets)}",
        f"Matches Found: {len(report.matches)}",
        "",
        "> Analyst review required. This report supports triage and does not replace vendor guidance or engineering validation.",
        "",
        "## Prioritized Findings",
        "",
    ]
    if not report.matches:
        lines.extend(["No matching local assets were identified.", ""])
        return "\n".join(lines)
    for index, match in enumerate(report.matches, start=1):
        lines.extend(render_match(index, match))
    return "\n".join(lines)


def render_match(index: int, match: AdvisoryMatch) -> list[str]:
    """Render one prioritized finding."""
    advisory = match.advisory
    asset = match.asset
    actions = "\n".join(f"- {action}" for action in advisory.recommended_actions)
    mitre = ", ".join(advisory.mitre_attack_ics) if advisory.mitre_attack_ics else "Not mapped"
    cves = ", ".join(advisory.cve_ids) if advisory.cve_ids else "Not listed"
    return [
        f"### Priority {index}: {advisory.advisory_id}",
        "",
        f"- Asset: {asset.asset_id}",
        f"- Vendor/Product: {asset.vendor} {asset.product_family}",
        f"- Model/Firmware: {asset.model} / {asset.firmware_version}",
        f"- Criticality: {asset.criticality.upper()}",
        f"- CVSS: {advisory.cvss_score}",
        f"- Priority Score: {match.priority.value:.1f}",
        f"- CVEs: {cves}",
        f"- MITRE ATT&CK ICS: {mitre}",
        "",
        f"Summary: {advisory.plain_language_summary}",
        "",
        "Recommended Actions:",
        actions or "- Review vendor advisory.",
        "",
    ]
