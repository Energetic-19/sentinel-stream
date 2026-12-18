import argparse
from pathlib import Path
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from sentinel_stream.detector import AnomalyDetector
from sentinel_stream.models import Incident, LogEvent
from sentinel_stream.parser import parse_log_line
from sentinel_stream.simulator import generate_chaos_scenario, generate_healthy_batch
from sentinel_stream.storage import TelemetryStore

console = Console()

def print_banner() -> None:
    console.print(
        Panel.fit(
            "[bold white]Sentinel-Stream — Real-Time Log Anomaly & Incident Correlation Engine[/bold white]\n"
            "[dim]Sliding-Window Z-Score Detection • Upstream Root-Cause Graph • DuckDB Telemetry[/dim]",
            border_style="cyan",
        )
    )

def ingest_batch(
    events: list[LogEvent], detector: AnomalyDetector, store: TelemetryStore
) -> list[Incident]:
    incidents_map: dict[str, Incident] = {}
    for ev in events:
        store.insert_event(ev)
        inc = detector.process_event(ev)
        if inc:
            store.upsert_incident(inc)
            incidents_map[inc.incident_id] = inc
    return list(incidents_map.values())

def render_window_metrics(detector: AnomalyDetector) -> None:
    metrics = detector.get_all_metrics()
    if not metrics:
        console.print("[yellow]No events in active sliding window yet. Run a simulation or ingest logs first.[/yellow]")
        return

    table = Table(title="Live Sliding-Window Service Metrics (60s Window)", show_lines=True, expand=True)
    table.add_column("Service", style="cyan")
    table.add_column("Events", justify="right")
    table.add_column("Errors", justify="right")
    table.add_column("Error Rate", justify="right")
    table.add_column("Avg Latency", justify="right")
    table.add_column("P95 Latency", justify="right")
    table.add_column("Latency Z-Score", justify="right")

    for m in metrics:
        err_color = "green" if m.error_rate_pct < 5 else ("yellow" if m.error_rate_pct < 20 else "red")
        z_color = "green" if m.latency_zscore < 2.0 else ("yellow" if m.latency_zscore < 2.5 else "red")
        table.add_row(
            m.service,
            str(m.total_events),
            str(m.error_count),
            f"[{err_color}]{m.error_rate_pct:.1f}%[/{err_color}]",
            f"{m.avg_latency_ms:.1f} ms",
            f"{m.p95_latency_ms:.1f} ms",
            f"[{z_color}]{m.latency_zscore:.2f}[/{z_color}]",
        )
    console.print(table)

def render_incidents(rows: list[dict]) -> None:
    if not rows:
        console.print("[green]No correlated incidents recorded.[/green]")
        return

    table = Table(title="Correlated Incidents & Root-Cause Attribution", show_lines=True, expand=True)
    table.add_column("Incident ID", style="bold cyan", no_wrap=True)
    table.add_column("Impacted Service", style="white")
    table.add_column("Root Cause", style="bold magenta")
    table.add_column("Type", style="yellow")
    table.add_column("Severity", justify="center")
    table.add_column("Status", justify="center")
    table.add_column("Events", justify="right")
    table.add_column("Summary", style="dim", overflow="fold")

    for r in rows:
        sev = r["severity"]
        sev_badge = f"[bold red]{sev}[/bold red]" if sev in ("CRITICAL", "ERROR") else f"[yellow]{sev}[/yellow]"
        st = r["status"]
        st_badge = f"[bold red]{st}[/bold red]" if st == "OPEN" else f"[green]{st}[/green]"
        table.add_row(
            r["incident_id"],
            r["service"],
            r["root_cause_service"] or r["service"],
            r["anomaly_type"],
            sev_badge,
            st_badge,
            str(r["event_count"]),
            r["summary"],
        )
    console.print(table)

def render_duckdb_summary(store: TelemetryStore) -> None:
    rows = store.fetch_service_summary()
    if not rows:
        console.print("[yellow]No historical telemetry stored in DuckDB yet.[/yellow]")
        return

    table = Table(title="DuckDB Historical Service Telemetry Summary", show_lines=True, expand=True)
    table.add_column("Service", style="cyan")
    table.add_column("Total Logs", justify="right")
    table.add_column("Error Logs", justify="right")
    table.add_column("Avg Latency", justify="right")
    table.add_column("Max Latency", justify="right")

    for r in rows:
        table.add_row(
            r["service"],
            str(r["total_logs"]),
            str(r["error_logs"]),
            f"{r['avg_latency_ms']} ms",
            f"{r['max_latency_ms']} ms",
        )
    console.print(table)

def interactive_menu() -> None:
    detector = AnomalyDetector()
    store = TelemetryStore()
    print_banner()
    has_selected = False

    while True:
        console.print("\n[bold]Select Sentinel-Stream Action:[/bold]")
        console.print("  [cyan]1[/cyan] - Simulate healthy baseline traffic (30 events)")
        console.print("  [cyan]2[/cyan] - Simulate Chaos Scenario: Database Outage Cascade (Root-Cause Correlation)")
        console.print("  [cyan]3[/cyan] - Simulate Chaos Scenario: Auth Service Latency Spike (Z-Score Detection)")
        console.print("  [cyan]4[/cyan] - Parse & ingest a custom raw log line (JSON / Nginx / key=value)")
        console.print("  [cyan]5[/cyan] - View live sliding-window metrics")
        console.print("  [cyan]6[/cyan] - View correlated incidents & DuckDB historical summary")
        console.print("  [cyan]7[/cyan] - Start FastAPI ingestion server (port 8000)")
        console.print("  [cyan]0[/cyan] - Exit")

        choice = Prompt.ask("\nChoice", choices=["1", "2", "3", "4", "5", "6", "7", "0"], default="2")

        if choice == "0":
            console.print("[dim]Shutting down Sentinel-Stream.[/dim]")
            break

        if has_selected:
            console.clear()
            print_banner()
        has_selected = True

        if choice == "1":
            events = generate_healthy_batch(count=30)
            ingest_batch(events, detector, store)
            console.print(f"[green]Ingested {len(events)} healthy baseline events.[/green]")
            render_window_metrics(detector)

        elif choice == "2":
            events = generate_chaos_scenario("db_cascade")
            incidents = ingest_batch(events, detector, store)
            console.print(f"[bold yellow]Simulated DB cascade ({len(events)} events) -> {len(incidents)} correlated incidents triggered.[/bold yellow]")
            render_window_metrics(detector)
            render_incidents(store.fetch_incidents(limit=10))

        elif choice == "3":
            events = generate_chaos_scenario("latency_spike")
            incidents = ingest_batch(events, detector, store)
            console.print(f"[bold yellow]Simulated latency spike ({len(events)} events) -> {len(incidents)} incidents triggered.[/bold yellow]")
            render_window_metrics(detector)
            render_incidents(store.fetch_incidents(limit=10))

        elif choice == "4":
            sample = 'level=ERROR service=payments-api latency_ms=940.5 status=500 trace_id=tx-901 msg="Upstream timeout"'
            raw = Prompt.ask("\nPaste raw log line", default=sample)
            try:
                ev = parse_log_line(raw)
                incidents = ingest_batch([ev], detector, store)
                console.print(f"[green]Parsed ({ev.raw_source}) -> service={ev.service}, severity={ev.severity.value}, latency={ev.latency_ms}ms[/green]")
                if incidents:
                    render_incidents(store.fetch_incidents(limit=5))
            except Exception as exc:
                console.print(f"[bold red]Parse error:[/bold red] {exc}")

        elif choice == "5":
            render_window_metrics(detector)

        elif choice == "6":
            render_incidents(store.fetch_incidents(limit=15))
            render_duckdb_summary(store)

        elif choice == "7":
            console.print("[bold cyan]Starting FastAPI server on http://127.0.0.1:8000 (Ctrl+C to stop)...[/bold cyan]")
            uvicorn.run("sentinel_stream.api:app", host="127.0.0.1", port=8000, reload=False)

def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel-Stream Log Anomaly & Incident Correlation CLI")
    subparsers = parser.add_subparsers(dest="command", required=False)

    sim_p = subparsers.add_parser("simulate", help="Run a traffic or chaos simulation")
    sim_p.add_argument("--scenario", choices=["healthy", "db_cascade", "latency_spike"], default="db_cascade")

    subparsers.add_parser("serve", help="Run FastAPI ingestion server")

    args = parser.parse_args()
    if args.command is None:
        interactive_menu()
    elif args.command == "simulate":
        detector = AnomalyDetector()
        store = TelemetryStore()
        events = generate_healthy_batch(30) if args.scenario == "healthy" else generate_chaos_scenario(args.scenario)
        ingest_batch(events, detector, store)
        render_window_metrics(detector)
        render_incidents(store.fetch_incidents(limit=10))
    elif args.command == "serve":
        uvicorn.run("sentinel_stream.api:app", host="127.0.0.1", port=8000, reload=True)

if __name__ == "__main__":
    main()