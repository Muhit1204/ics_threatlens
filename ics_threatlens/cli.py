"""Click CLI commands for ICS-ThreatLens."""

from __future__ import annotations

import logging
from pathlib import Path

import click
import yaml

from ics_threatlens.ingestion.file_loader import load_advisory_text
from ics_threatlens.matching.inventory_loader import load_inventory
from ics_threatlens.matching.matcher import match_advisories
from ics_threatlens.models import Report
from ics_threatlens.parser.fixture_parser import FixtureParser
from ics_threatlens.parser.gemini_parser import GeminiParser
from ics_threatlens.reporting.markdown_report import render_markdown
from ics_threatlens.session import AnalysisSession
from ics_threatlens.utils.env_loader import load_project_env
from ics_threatlens.utils.error_handler import UserSafeError, configure_app_logging, safe_error_message


@click.group()
@click.option("--debug", is_flag=True, help="Show detailed exceptions in the terminal.")
@click.pass_context
def main(ctx: click.Context, debug: bool) -> None:
    """Analyze public ICS advisories against a local asset inventory."""
    root = Path.cwd()
    load_project_env(root / ".env")
    configure_app_logging(root / "cache" / "app.log", debug)
    ctx.obj = {"debug": debug, "session": AnalysisSession(project_root=root)}


@main.command()
@click.option("--inventory", "inventory_path", required=True, type=click.Path(path_type=Path))
@click.option("--output", "output_path", default=Path("output/report.md"), type=click.Path(path_type=Path))
@click.option("--offline", is_flag=True, help="Use bundled parsed advisory fixtures.")
@click.option("--advisory-file", type=click.Path(path_type=Path), help="Local public advisory text file.")
@click.pass_context
def analyze(ctx: click.Context, inventory_path: Path, output_path: Path, offline: bool, advisory_file: Path | None) -> None:
    """Parse advisories, match local assets, and write a Markdown report."""
    try:
        session: AnalysisSession = ctx.obj["session"]
        assets = load_inventory(inventory_path)
        advisories = _load_advisories(session, offline, advisory_file)
        matches = match_advisories(assets, advisories)
        session.parsed_advisories.extend(advisories)
        session.matches.extend(matches)
        markdown = render_markdown(Report(advisories=advisories, assets=assets, matches=matches))
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as handle:
            handle.write(markdown)
        click.echo(f"Report written: {output_path.as_posix()}")
    except Exception as exc:
        _handle_cli_error(ctx, exc)


@main.command("parse-advisory")
@click.option("--advisory-file", required=True, type=click.Path(path_type=Path))
@click.option("--offline", is_flag=True, help="Use fixture parser instead of a live API.")
@click.pass_context
def parse_advisory(ctx: click.Context, advisory_file: Path, offline: bool) -> None:
    """Parse one public advisory and print non-sensitive structured metadata."""
    try:
        session: AnalysisSession = ctx.obj["session"]
        advisories = _load_advisories(session, offline, advisory_file)
        advisory = advisories[0]
        click.echo(f"{advisory.advisory_id}: {advisory.vendor} {advisory.product_family}")
    except Exception as exc:
        _handle_cli_error(ctx, exc)


@main.command("validate-inventory")
@click.option("--inventory", "inventory_path", required=True, type=click.Path(path_type=Path))
@click.pass_context
def validate_inventory(ctx: click.Context, inventory_path: Path) -> None:
    """Validate a local YAML asset inventory."""
    try:
        assets = load_inventory(inventory_path)
        click.echo(f"Inventory valid. Asset count: {len(assets)}")
    except Exception as exc:
        _handle_cli_error(ctx, exc)


def _load_advisories(session: AnalysisSession, offline: bool, advisory_file: Path | None):
    """Load parsed advisories through the selected parser."""
    if offline:
        parser = FixtureParser(session, Path("tests/fixtures"))
        advisory_ids = ["advisory_01", "advisory_02", "advisory_03"]
        return [parser.parse("", advisory_id) for advisory_id in advisory_ids]
    if advisory_file is None:
        raise UserSafeError("Live mode requires a local advisory text file.")
    settings = _load_settings(Path("config/settings.yaml"))
    parser = GeminiParser(
        session,
        model=settings["ai"]["model"],
        endpoint=settings["ai"]["endpoint"],
        audit_log_path=Path(settings["ai"]["api_audit_log"]),
    )
    return [parser.parse(load_advisory_text(advisory_file), advisory_file.stem)]


def _load_settings(path: Path) -> dict:
    """Load settings with safe YAML parsing."""
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def _handle_cli_error(ctx: click.Context, exc: Exception) -> None:
    """Log details and show only generic terminal errors unless debug is set."""
    logging.exception("CLI command failed")
    if ctx.obj.get("debug"):
        raise exc
    message = str(exc) if isinstance(exc, UserSafeError) else "Operation failed. See cache/app.log for details."
    raise click.ClickException(safe_error_message(message)) from exc
