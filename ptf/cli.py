from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

from ptf.caldera.adversary_profiles import AdversaryProfileLoader
from ptf.caldera.client import CalderaClient
from ptf.caldera.operation_poller import OperationPoller, OperationTimeoutError
from ptf.core.config import Settings
from ptf.core.models import OperationResult
from ptf.coverage.calculator import CoverageCalculator
from ptf.coverage.navigator_export import NavigatorExporter
from ptf.coverage.report_generator import ReportGenerator
from ptf.elastic.alert_poller import AlertPoller
from ptf.elastic.client import ElasticClient
from ptf.elastic.rules_loader import RulesLoader

console = Console()


def _load_settings() -> Settings:
    return Settings()


# ---------------------------------------------------------------------------
# CLI root
# ---------------------------------------------------------------------------

@click.group()
@click.version_option("0.1.0", prog_name="ptf")
def main() -> None:
    """Purple Team Framework — offensive-to-defensive coverage measurement."""


# ---------------------------------------------------------------------------
# ptf run
# ---------------------------------------------------------------------------

@main.command("run")
@click.option("--profile", default="all", show_default=True, help='Adversary profile name or "all"')
@click.option("--profiles-dir", default="./adversary_profiles", show_default=True)
@click.option("--rules-dir", default="./detection_rules", show_default=True)
@click.option("--output-dir", default="./reports", show_default=True)
@click.option("--alert-wait", default=60, show_default=True, help="Seconds to wait after simulation for alerts")
@click.option("--dry-run", is_flag=True, help="Print plan without executing")
@click.option("--no-load-rules", is_flag=True, help="Skip loading rules into Elastic")
@click.option("--verbose", is_flag=True, help="Show each technique as it runs")
def cmd_run(
    profile: str,
    profiles_dir: str,
    rules_dir: str,
    output_dir: str,
    alert_wait: int,
    dry_run: bool,
    no_load_rules: bool,
    verbose: bool,
) -> None:
    """Run an adversary simulation and measure detection coverage."""
    asyncio.run(
        _run_async(profile, profiles_dir, rules_dir, output_dir, alert_wait, dry_run, no_load_rules, verbose)
    )


async def _run_async(
    profile: str,
    profiles_dir: str,
    rules_dir: str,
    output_dir: str,
    alert_wait: int,
    dry_run: bool,
    no_load_rules: bool,
    verbose: bool,
) -> None:
    settings = _load_settings()
    loader = AdversaryProfileLoader()

    # Load profiles
    if profile == "all":
        profiles = loader.load_all(profiles_dir)
    else:
        p = loader.load_by_name(profiles_dir, profile)
        if p is None:
            console.print(f"[red]Profile '{profile}' not found in {profiles_dir}[/red]")
            sys.exit(1)
        profiles = [p]

    if not profiles:
        console.print(f"[red]No profiles found in {profiles_dir}[/red]")
        sys.exit(1)

    console.print(Panel.fit(
        f"[bold cyan]Purple Team Framework[/bold cyan]\n"
        f"Profiles: [yellow]{', '.join(p.name for p in profiles)}[/yellow]\n"
        f"Rules dir: {rules_dir}\n"
        f"Output dir: {output_dir}\n"
        f"Alert wait: {alert_wait}s",
        title="[bold]PTF Run Plan[/bold]",
    ))

    if dry_run:
        _print_dry_run(profiles, rules_dir, output_dir, alert_wait, no_load_rules)
        return

    # Health checks
    async with CalderaClient(settings) as caldera:
        caldera_ok = await caldera.health_check()
    async with ElasticClient(settings) as elastic:
        elastic_ok = await elastic.health_check()

    status_table = Table(box=box.SIMPLE_HEAD)
    status_table.add_column("Service", style="bold")
    status_table.add_column("Status")
    status_table.add_row("Caldera", "[green]✓ OK[/green]" if caldera_ok else "[red]✗ DOWN[/red]")
    status_table.add_row("Elastic", "[green]✓ OK[/green]" if elastic_ok else "[red]✗ DOWN[/red]")
    console.print(status_table)

    if not caldera_ok:
        console.print("[red bold]Caldera is not reachable. Check docker-compose or PTF_CALDERA_URL.[/red bold]")
        sys.exit(1)
    if not elastic_ok:
        console.print("[red bold]Elasticsearch is not reachable. Check docker-compose or PTF_ELASTIC_URL.[/red bold]")
        sys.exit(1)

    # Load detection rules
    if not no_load_rules:
        console.print("\n[bold]Loading detection rules into Elastic...[/bold]")
        async with ElasticClient(settings) as elastic:
            rules_loader = RulesLoader(elastic)
            loaded_rules = await rules_loader.load_all_rules(rules_dir)
        console.print(f"[green]Loaded {len(loaded_rules)} rules.[/green]")

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    calculator = CoverageCalculator(settings.history_file)
    exporter = NavigatorExporter()
    reporter = ReportGenerator()

    for adv_profile in profiles:
        console.print(f"\n[bold cyan]▶ Running profile: {adv_profile.name}[/bold cyan]")

        async with CalderaClient(settings) as caldera:
            # Upload profile → adversary_id
            console.print(f"  Uploading adversary profile to Caldera...")
            try:
                adversary_id = await caldera.upload_adversary_profile(adv_profile)
                console.print(f"  [green]Adversary ID: {adversary_id}[/green]")
            except Exception as e:
                console.print(f"  [red]Failed to upload adversary: {e}[/red]")
                continue

            # Create operation
            op_name = f"PTF-{adv_profile.threat_actor}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
            console.print(f"  Creating operation: {op_name}")
            try:
                operation_id = await caldera.create_operation(
                    op_name, adversary_id, settings.caldera_agent_group
                )
                console.print(f"  [green]Operation ID: {operation_id}[/green]")
            except Exception as e:
                console.print(f"  [red]Failed to create operation: {e}[/red]")
                continue

            started_at = datetime.now(tz=timezone.utc)

            # Poll until done
            console.print(f"  Polling operation (timeout: {settings.caldera_operation_timeout_seconds}s)...")
            poller = OperationPoller(caldera, settings)
            try:
                links = await poller.run_and_wait(operation_id)
            except OperationTimeoutError as e:
                console.print(f"  [yellow]⚠ {e}[/yellow]")
                links = await caldera.get_operation_links(operation_id)

        finished_at = datetime.now(tz=timezone.utc)

        # Parse links → TechniqueResults
        tech_results = poller.parse_links_to_technique_results(links, adv_profile)

        if verbose:
            for r in tech_results:
                icon = "✓" if r.sim_status == "success" else "✗"
                console.print(f"    {icon} {r.technique_id} {r.technique_name} — {r.sim_status}")

        # Wait for alerts then correlate
        console.print(f"\n  [yellow]Waiting {alert_wait}s for detections to process...[/yellow]")
        async with ElasticClient(settings) as elastic:
            alert_poller = AlertPoller(elastic, settings)
            tech_results = await alert_poller.correlate_alerts_to_results(
                tech_results, started_at, wait_seconds=alert_wait
            )

        # Build OperationResult
        op_result = OperationResult(
            operation_id=operation_id,
            operation_name=op_name,
            adversary_profile=adv_profile.name,
            started_at=started_at,
            finished_at=finished_at,
            technique_results=tech_results,
        )
        op_result.compute_stats()

        # Calculate coverage
        coverage_report = calculator.calculate(op_result)
        calculator.save_to_history(op_result)

        # Generate outputs
        slug = adv_profile.threat_actor.lower().replace(" ", "_")
        ts = started_at.strftime("%Y%m%d_%H%M%S")
        html_path = f"{output_dir}/{slug}_{ts}_report.html"
        json_path = f"{output_dir}/{slug}_{ts}_report.json"
        nav_path = f"{output_dir}/{slug}_{ts}_navigator.json"

        reporter.generate_html(coverage_report, html_path)
        reporter.generate_json(coverage_report, json_path)
        exporter.export(coverage_report, nav_path)

        # Summary table
        _print_summary_table(coverage_report, op_result)
        console.print(reporter.generate_markdown_summary(coverage_report))

        console.print(f"\n[bold green]Reports written:[/bold green]")
        console.print(f"  HTML:      {html_path}")
        console.print(f"  JSON:      {json_path}")
        console.print(f"  Navigator: {nav_path}")


def _print_dry_run(profiles, rules_dir, output_dir, alert_wait, no_load_rules) -> None:
    console.print("\n[bold yellow]DRY RUN — no actions will be taken[/bold yellow]\n")
    if not no_load_rules:
        ndjson_files = list(Path(rules_dir).rglob("*.ndjson"))
        console.print(f"[cyan]1.[/cyan] Load {len(ndjson_files)} detection rules from [dim]{rules_dir}[/dim]")

    for i, p in enumerate(profiles, start=2 if not no_load_rules else 1):
        console.print(f"[cyan]{i}.[/cyan] Run profile: [bold]{p.name}[/bold] ({p.threat_actor})")
        for t in p.techniques:
            console.print(f"     → {t['id']} {t.get('name', '')} [{t.get('tactic', '')}]")
        console.print(f"     Wait {alert_wait}s for alerts, then correlate detections")
        console.print(f"     Write HTML/JSON/Navigator to [dim]{output_dir}[/dim]")

    console.print("\n[green]Ready to run. Remove --dry-run to execute.[/green]")


def _print_summary_table(coverage_report, op_result) -> None:
    table = Table(title="Detection Summary", box=box.ROUNDED, show_header=True)
    table.add_column("Tactic", style="bold")
    table.add_column("Simulated", justify="center")
    table.add_column("Detected", justify="center")
    table.add_column("Missed", justify="center")
    table.add_column("Coverage %", justify="right")

    for tactic, tc in sorted(coverage_report.by_tactic.items()):
        if tc.simulated == 0:
            continue
        pct = tc.coverage_pct
        color = "green" if pct >= 80 else ("yellow" if pct >= 50 else "red")
        table.add_row(
            tactic,
            str(tc.simulated),
            f"[green]{tc.detected}[/green]",
            f"[red]{tc.simulated - tc.detected}[/red]",
            f"[{color}]{pct:.1f}%[/{color}]",
        )

    console.print(table)
    overall = coverage_report.overall_coverage_pct
    color = "green" if overall >= 80 else ("yellow" if overall >= 50 else "red")
    console.print(f"\n[bold]Overall detection rate: [{color}]{overall:.1f}%[/{color}][/bold]  "
                  f"({op_result.detected_count}/{op_result.simulated_count} techniques)\n")


# ---------------------------------------------------------------------------
# ptf status
# ---------------------------------------------------------------------------

@main.command("status")
def cmd_status() -> None:
    """Check Caldera and Elastic connectivity."""
    asyncio.run(_status_async())


async def _status_async() -> None:
    settings = _load_settings()

    table = Table(title="PTF Service Status", box=box.ROUNDED)
    table.add_column("Service", style="bold")
    table.add_column("URL")
    table.add_column("Status")
    table.add_column("Details")

    async with CalderaClient(settings) as caldera:
        caldera_ok = await caldera.health_check()
        if caldera_ok:
            try:
                agents = await caldera.get_agents()
                agent_info = f"{len(agents)} agent(s)"
            except Exception:
                agent_info = "—"
        else:
            agent_info = "—"

    async with ElasticClient(settings) as elastic:
        elastic_ok = await elastic.health_check()
        if elastic_ok:
            try:
                rules = await elastic.get_kibana_rules()
                rules_info = f"{len(rules)} rules loaded"
            except Exception:
                rules_info = "Kibana not reachable"
        else:
            rules_info = "—"

    table.add_row(
        "Caldera",
        settings.caldera_url,
        "[green]● ONLINE[/green]" if caldera_ok else "[red]● OFFLINE[/red]",
        agent_info,
    )
    table.add_row(
        "Elasticsearch",
        settings.elastic_url,
        "[green]● ONLINE[/green]" if elastic_ok else "[red]● OFFLINE[/red]",
        rules_info if elastic_ok else "—",
    )
    table.add_row(
        "Kibana",
        settings.elastic_kibana_url,
        "[green]● ONLINE[/green]" if elastic_ok else "[red]● OFFLINE[/red]",
        rules_info,
    )
    console.print(table)


# ---------------------------------------------------------------------------
# ptf rules
# ---------------------------------------------------------------------------

@main.group("rules")
def cmd_rules() -> None:
    """Manage detection rules in Elastic."""


@cmd_rules.command("load")
@click.option("--rules-dir", default="./detection_rules", show_default=True)
def rules_load(rules_dir: str) -> None:
    """Load all .ndjson files from rules-dir into Elastic."""
    asyncio.run(_rules_load_async(rules_dir))


async def _rules_load_async(rules_dir: str) -> None:
    settings = _load_settings()
    console.print(f"[bold]Loading rules from {rules_dir}...[/bold]")
    async with ElasticClient(settings) as elastic:
        loader = RulesLoader(elastic)
        loaded = await loader.load_all_rules(rules_dir)
    console.print(f"[green]Done. Loaded {len(loaded)} rules.[/green]")


@cmd_rules.command("list")
def rules_list() -> None:
    """Show all loaded detection rules in Elastic."""
    asyncio.run(_rules_list_async())


async def _rules_list_async() -> None:
    settings = _load_settings()
    async with ElasticClient(settings) as elastic:
        rules = await elastic.get_kibana_rules()

    if not rules:
        console.print("[yellow]No detection rules found in Kibana.[/yellow]")
        return

    table = Table(title=f"Detection Rules ({len(rules)} total)", box=box.ROUNDED)
    table.add_column("Rule ID", style="dim")
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("Enabled")
    table.add_column("Tags")

    for rule in sorted(rules, key=lambda r: r.get("name", "")):
        tags = ", ".join(rule.get("tags", []))
        enabled = "[green]✓[/green]" if rule.get("enabled") else "[red]✗[/red]"
        sev = rule.get("severity", "—")
        sev_color = {"critical": "red", "high": "yellow", "medium": "blue", "low": "dim"}.get(sev, "white")
        table.add_row(
            rule.get("rule_id", "")[:12],
            rule.get("name", ""),
            f"[{sev_color}]{sev}[/{sev_color}]",
            enabled,
            tags,
        )

    console.print(table)


# ---------------------------------------------------------------------------
# ptf coverage
# ---------------------------------------------------------------------------

@main.command("coverage")
@click.option("--history-file", default="./reports/history.json", show_default=True)
def cmd_coverage(history_file: str) -> None:
    """Show coverage trend from history.json."""
    path = Path(history_file)
    if not path.exists():
        console.print(f"[yellow]No history file found at {history_file}. Run 'ptf run' first.[/yellow]")
        return

    import json
    from ptf.core.models import OperationResult

    raw = json.loads(path.read_text())
    history = [OperationResult.model_validate(item) for item in raw]

    table = Table(title="Coverage History", box=box.ROUNDED)
    table.add_column("Timestamp")
    table.add_column("Profile")
    table.add_column("Simulated", justify="center")
    table.add_column("Detected", justify="center")
    table.add_column("Rate", justify="right")

    for op in history[-20:]:  # last 20 runs
        pct = op.detection_rate_pct
        color = "green" if pct >= 80 else ("yellow" if pct >= 50 else "red")
        table.add_row(
            op.started_at.strftime("%Y-%m-%d %H:%M"),
            op.adversary_profile[:40],
            str(op.simulated_count),
            str(op.detected_count),
            f"[{color}]{pct:.1f}%[/{color}]",
        )

    console.print(table)


# ---------------------------------------------------------------------------
# ptf navigator
# ---------------------------------------------------------------------------

@main.command("navigator")
@click.option("--history-file", default="./reports/history.json", show_default=True)
@click.option("--output", default="./reports/navigator_layer.json", show_default=True)
def cmd_navigator(history_file: str, output: str) -> None:
    """Export ATT&CK Navigator layer from latest history entry."""
    import json
    from ptf.core.models import OperationResult

    path = Path(history_file)
    if not path.exists():
        console.print(f"[yellow]No history file at {history_file}.[/yellow]")
        return

    raw = json.loads(path.read_text())
    if not raw:
        console.print("[yellow]History is empty.[/yellow]")
        return

    op_result = OperationResult.model_validate(raw[-1])
    calculator = CoverageCalculator(history_file)
    report = calculator.calculate(op_result)

    exporter = NavigatorExporter()
    exporter.export(report, output)
    console.print(f"[green]Navigator layer written to {output}[/green]")
    console.print(f"Import at: [link]https://mitre-attack.github.io/attack-navigator/[/link]")


# ---------------------------------------------------------------------------
# ptf profiles
# ---------------------------------------------------------------------------

@main.group("profiles")
def cmd_profiles() -> None:
    """Manage adversary profiles."""


@cmd_profiles.command("list")
@click.option("--profiles-dir", default="./adversary_profiles", show_default=True)
def profiles_list(profiles_dir: str) -> None:
    """List all available adversary profiles."""
    loader = AdversaryProfileLoader()
    profiles = loader.load_all(profiles_dir)

    if not profiles:
        console.print(f"[yellow]No profiles found in {profiles_dir}[/yellow]")
        return

    table = Table(title="Adversary Profiles", box=box.ROUNDED)
    table.add_column("File")
    table.add_column("Name")
    table.add_column("Threat Actor")
    table.add_column("Techniques", justify="center")
    table.add_column("Tactics")

    for p in profiles:
        tactics = ", ".join(sorted(set(t.get("tactic", "") for t in p.techniques)))
        fname = loader.list_available(profiles_dir)
        table.add_row(
            "—",
            p.name[:50],
            p.threat_actor,
            str(len(p.techniques)),
            tactics[:60],
        )

    console.print(table)


if __name__ == "__main__":
    main()
