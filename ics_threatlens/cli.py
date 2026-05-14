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
@click.option("--from-cache", is_flag=True, help="Load advisories from SQLite cache (no API calls).")
@click.option("--advisory-dir", type=click.Path(path_type=Path), help="Directory of .txt advisory files for batch parsing.")
@click.pass_context
def analyze(
    ctx: click.Context,
    inventory_path: Path,
    output_path: Path,
    offline: bool,
    advisory_file: Path | None,
    from_cache: bool,
    advisory_dir: Path | None,
) -> None:
    """Parse advisories, match local assets, and write a Markdown report."""
    try:
        session: AnalysisSession = ctx.obj["session"]
        _validate_analyze_options(offline, advisory_file, from_cache, advisory_dir)
        settings = _load_settings(Path("config/settings.yaml"))
        assets = load_inventory(inventory_path)
        advisories = _load_advisories(
            session,
            offline=offline,
            advisory_file=advisory_file,
            from_cache=from_cache,
            advisory_dir=advisory_dir,
            settings=settings,
        )
        scoring_cfg = settings.get("scoring", {})
        matches = match_advisories(assets, advisories, scoring_config=scoring_cfg)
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
        settings = _load_settings(Path("config/settings.yaml"))
        advisories = _load_advisories(session, offline=offline, advisory_file=advisory_file, settings=settings)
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


@main.command("fetch-advisories")
@click.option("--max-fetch", default=20, show_default=True, help="Max advisory pages to download.")
@click.option("--provider", default=None, help="Override AI provider: gemini|claude.")
@click.pass_context
def fetch_advisories(ctx: click.Context, max_fetch: int, provider: str | None) -> None:
    """Fetch live CISA advisories, parse, and store in local SQLite cache."""
    try:
        session: AnalysisSession = ctx.obj["session"]
        settings = _load_settings(Path("config/settings.yaml"))
        audit_log = Path(settings["ai"]["api_audit_log"])
        parser = _build_parser(session, settings, provider_override=provider)

        from ics_threatlens.cache.advisory_store import AdvisoryStore
        from ics_threatlens.ingestion.cisa_fetcher import fetch_and_store_cisa_advisories

        store = AdvisoryStore()
        try:
            fetched, stored = fetch_and_store_cisa_advisories(
                store, parser, audit_log, max_fetch=max_fetch
            )
        finally:
            store.close()

        click.echo(f"Fetched: {fetched}  Stored: {stored}")
    except Exception as exc:
        _handle_cli_error(ctx, exc)


@main.command("cache-status")
@click.pass_context
def cache_status(ctx: click.Context) -> None:
    """Show local advisory cache statistics."""
    try:
        from ics_threatlens.cache.advisory_store import AdvisoryStore

        store = AdvisoryStore()
        try:
            count = store.count()
            size_mb = store.size_bytes() / (1024 * 1024)
            oldest = store.oldest_fetched_at() or "—"
            newest = store.newest_fetched_at() or "—"
        finally:
            store.close()

        try:
            from rich.table import Table
            from rich.console import Console

            table = Table(title="ICS-ThreatLens Advisory Cache")
            table.add_column("Field", style="bold")
            table.add_column("Value")
            table.add_row("Advisories", str(count))
            table.add_row("DB Size", f"{size_mb:.2f} MB")
            table.add_row("Oldest Fetched", oldest)
            table.add_row("Newest Fetched", newest)
            Console().print(table)
        except ImportError:
            click.echo(f"Advisories: {count}")
            click.echo(f"DB Size:    {size_mb:.2f} MB")
            click.echo(f"Oldest:     {oldest}")
            click.echo(f"Newest:     {newest}")
    except Exception as exc:
        _handle_cli_error(ctx, exc)


def _validate_analyze_options(
    offline: bool,
    advisory_file: Path | None,
    from_cache: bool,
    advisory_dir: Path | None,
) -> None:
    """Raise UserSafeError on mutually exclusive option combinations."""
    if offline:
        return
    sources = [x for x in [advisory_file, from_cache or None, advisory_dir] if x]
    if len(sources) > 1:
        raise UserSafeError(
            "--from-cache, --advisory-file, and --advisory-dir are mutually exclusive."
        )


def _load_advisories(
    session: AnalysisSession,
    offline: bool = False,
    advisory_file: Path | None = None,
    from_cache: bool = False,
    advisory_dir: Path | None = None,
    settings: dict | None = None,
):
    """Load parsed advisories through the selected source."""
    if offline:
        parser = FixtureParser(session, Path("tests/fixtures"))
        advisory_ids = ["advisory_01", "advisory_02", "advisory_03"]
        return [parser.parse("", advisory_id) for advisory_id in advisory_ids]

    if from_cache:
        from ics_threatlens.cache.advisory_store import AdvisoryStore
        store = AdvisoryStore()
        try:
            return store.get_all()
        finally:
            store.close()

    if advisory_dir is not None:
        if settings is None:
            raise UserSafeError("Settings required for advisory-dir batch parsing.")
        parser = _build_parser(session, settings)
        txt_files = sorted(advisory_dir.glob("*.txt"))
        return [
            parser.parse(load_advisory_text(f), f.stem)
            for f in txt_files
        ]

    if advisory_file is None:
        raise UserSafeError("Live mode requires --advisory-file, --from-cache, or --advisory-dir.")
    if settings is None:
        raise UserSafeError("Settings required for live advisory parsing.")
    parser = _build_parser(session, settings)
    return [parser.parse(load_advisory_text(advisory_file), advisory_file.stem)]


def _build_parser(
    session: AnalysisSession,
    settings: dict,
    provider_override: str | None = None,
):
    """Instantiate the configured AI parser."""
    provider = provider_override or settings["ai"].get("provider", "gemini")
    audit_log = Path(settings["ai"]["api_audit_log"])
    if provider == "claude":
        from ics_threatlens.parser.claude_parser import ClaudeParser
        claude_cfg = settings["ai"].get("claude", {})
        return ClaudeParser(
            session,
            model=claude_cfg.get("model", "claude-haiku-4-5-20251001"),
            audit_log_path=audit_log,
            max_tokens=int(claude_cfg.get("max_tokens", 1024)),
        )
    return GeminiParser(
        session,
        model=settings["ai"]["model"],
        endpoint=settings["ai"]["endpoint"],
        audit_log_path=audit_log,
    )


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
