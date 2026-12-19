"""
OctoRecon V2: Modern, High-Performance Passive Web Reconnaissance Framework
Command-Line Interface (CLI) & Web Server Controller
"""

import typer
import asyncio
import sys
from pathlib import Path
from typing import List, Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.scanner import Scanner
from core.module_loader import load_modules
from core.exporter import export_to_csv, export_to_pdf
import database
from config import WEB_HOST, WEB_PORT

app = typer.Typer(
    help=
    "🐙 OctoRecon V2: High-Performance Passive Intelligence & Web Reconnaissance Framework.",
    rich_markup_mode="rich",
    no_args_is_help=True,
    context_settings={"help_option_names": ["-h", "--help"]},
    epilog=
    ("Examples: "
     "octorecon scan https://example.com | "
     "octorecon scan https://example.com -m 'ssl,headers,firewall' --active | "
     "octorecon web --network | "
     "octorecon help <topic>"),
)
console = Console()

GRADE_ORDER = ["A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D", "F"]
SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _should_fail_ci(report, fail_on: Optional[str]) -> Optional[str]:
    """Returns a failure reason if report violates the --fail-on policy, else None."""
    if not fail_on:
        return None
    rule = fail_on.strip().upper()
    if rule in SEVERITY_ORDER:
        threshold_idx = SEVERITY_ORDER.index(rule)
        for mod in report.modules.values():
            for f in getattr(mod, "findings", []) or []:
                sev = f.severity.value if hasattr(
                    f.severity, "value") else str(f.severity).upper()
                if sev in SEVERITY_ORDER and SEVERITY_ORDER.index(
                        sev) >= threshold_idx:
                    return f"Finding '{f.title}' has severity {sev} (>= {rule})"
        return None
    if rule in GRADE_ORDER:
        if report.grade == "N/A":
            return None
        if report.grade in GRADE_ORDER and GRADE_ORDER.index(
                report.grade) > GRADE_ORDER.index(rule):
            return f"Security grade {report.grade} is below required minimum {rule}"
        return None
    return None


def _run_scan_sync(target: str,
                   modules: Optional[List[str]] = None,
                   active_mode: bool = False,
                   export_json: Optional[str] = None,
                   export_pdf: Optional[str] = None,
                   export_csv: Optional[str] = None,
                   quiet: bool = False,
                   json_stdout: bool = False,
                   fail_on: Optional[str] = None,
                   random_agent: Optional[bool] = None):
    """Internal runner to execute scan and handle exports cleanly."""
    is_quiet = quiet or json_stdout

    async def _run():
        async with Scanner(target=target,
                           selected_modules=modules,
                           quiet=is_quiet,
                           active_mode=active_mode,
                           random_agent=random_agent) as scanner:
            connected = await scanner.connect()
            if not connected:
                raise typer.Exit(code=1)

            try:
                await scanner.run_modules()
            finally:
                await scanner.finish()

        if json_stdout:
            sys.stdout.write(scanner.report.model_dump_json(indent=2) + "\n")

        report_dict = scanner.report.model_dump()

        # Handle file exports
        if export_json:
            with open(export_json, "w", encoding="utf-8") as f:
                f.write(scanner.report.model_dump_json(indent=4))
            if not is_quiet:
                console.print(
                    f"[bold green][✓] JSON report exported to: {export_json}[/bold green]"
                )

        if export_csv:
            export_to_csv(report_dict, export_csv)
            if not is_quiet:
                console.print(
                    f"[bold green][✓] CSV report exported to: {export_csv}[/bold green]"
                )

        if export_pdf:
            success = export_to_pdf(report_dict, export_pdf)
            if not is_quiet:
                if success:
                    console.print(
                        f"[bold green][✓] PDF executive report exported to: {export_pdf}[/bold green]"
                    )
                else:
                    console.print(
                        f"[bold red][!] PDF export failed (check ReportLab installation).[/bold red]"
                    )

        fail_reason = _should_fail_ci(scanner.report, fail_on)
        if fail_reason:
            if not json_stdout:
                console.print(f"[bold red][CI FAIL] {fail_reason}[/bold red]")
            raise typer.Exit(code=2)

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        console.print("\n[bold red][!][/bold red] Scan aborted by user.")
        raise typer.Exit(code=130)


# ==========================================================
# Core Scanning Commands
# ==========================================================


@app.command(rich_help_panel="Core Scanning")
def scan(
        url: Optional[str] = typer.Argument(
            None,
            help="The target URL or domain to scan (e.g., https://example.com)"
        ),
        targets_file: Optional[str] = typer.Option(
            None,
            "--targets-file",
            "-f",
            help="Path to a file with one target URL/domain per line"),
        modules: Optional[List[str]] = typer.
    Option(
        None,
        "--module",
        "-m",
        help="Specific module(s) to run (e.g., -m ssl -m dns or -m 'dns,ssl')"
    ),
        active: bool = typer.
    Option(
        False,
        "--active",
        "-a",
        help="Enable active probing (WAF trigger probe & path exposure checks)"
    ),
        export: Optional[str] = typer.Option(
            None, "--export", "-o", help="Export report to JSON file"),
        pdf: Optional[str] = typer.Option(
            None, "--pdf", help="Export executive report to PDF file"),
        csv: Optional[str] = typer.Option(None,
                                          "--csv",
                                          help="Export findings to CSV file"),
        quiet: bool = typer.Option(False,
                                   "--quiet",
                                   "-q",
                                   help="Suppress rich console output"),
        json_stdout: bool = typer.Option(
            False,
            "--json",
            help="Print JSON report to stdout (implies --quiet)"),
        fail_on: Optional[str] = typer.
    Option(
        None,
        "--fail-on",
        help=
        "Exit with code 2 if grade is below threshold (e.g., B) or finding severity >= threshold (e.g., HIGH)"
    ),
        random_agent: Optional[bool] = typer.Option(
            None,
            "--random-agent/--no-random-agent",
            help="Rotate realistic browser User-Agent headers per request")):
    """
    Run full concurrent reconnaissance scan against a target or batch file.
    """
    targets: List[str] = []
    if url:
        targets.append(url)
    if targets_file:
        p = Path(targets_file)
        if not p.exists():
            console.print(
                f"[red][!] Targets file not found: {targets_file}[/red]")
            raise typer.Exit(code=1)
        for line in p.read_text(encoding="utf-8").splitlines():
            cleaned = line.strip()
            if cleaned and not cleaned.startswith("#"):
                targets.append(cleaned)

    if not targets:
        console.print("[red][!] Provide a target URL or --targets-file.[/red]")
        raise typer.Exit(code=1)

    for target in targets:
        _run_scan_sync(target=target,
                       modules=modules,
                       active_mode=active,
                       export_json=export if len(targets) == 1 else None,
                       export_pdf=pdf if len(targets) == 1 else None,
                       export_csv=csv if len(targets) == 1 else None,
                       quiet=quiet,
                       json_stdout=json_stdout,
                       fail_on=fail_on,
                       random_agent=random_agent)


@app.command(rich_help_panel="Core Scanning")
def module(module_name: str = typer.Argument(
    ...,
    help="Module name, slug, or alias (e.g., ssl, dns, whois, tech, cookies)"),
           target: str = typer.Argument(
               ..., help="Target URL or domain (e.g., https://example.com)"),
           active: bool = typer.Option(False,
                                       "--active",
                                       "-a",
                                       help="Enable active probing mode"),
           export: Optional[str] = typer.Option(
               None, "--export", "-o", help="Export report to JSON file"),
           pdf: Optional[str] = typer.Option(None,
                                             "--pdf",
                                             help="Export report to PDF file"),
           csv: Optional[str] = typer.Option(
               None, "--csv", help="Export findings to CSV file"),
           random_agent: Optional[bool] = typer.Option(
               None,
               "--random-agent/--no-random-agent",
               help="Rotate realistic browser User-Agent headers per request")
           ):
    """
    Execute any single module dynamically against a target.
    """
    _run_scan_sync(target=target,
                   modules=[module_name],
                   active_mode=active,
                   export_json=export,
                   export_pdf=pdf,
                   export_csv=csv,
                   random_agent=random_agent)


# ==========================================================
# Dedicated Module CLI Shortcuts
# ==========================================================


@app.command(rich_help_panel="Security Audit Modules")
def dns(target: str = typer.Argument(
    ..., help="Target domain or host (e.g., example.com)"),
        subdomains: bool = typer.Option(
            False,
            "--subdomains",
            "-s",
            help="Include passive subdomain discovery"),
        graph: bool = typer.Option(
            False,
            "--graph",
            "-g",
            help="Display infrastructure relationship tree"),
        export: Optional[str] = typer.Option(None,
                                             "--export",
                                             "-o",
                                             help="Export to JSON"),
        pdf: Optional[str] = typer.Option(None, "--pdf", help="Export to PDF"),
        csv: Optional[str] = typer.Option(None, "--csv",
                                          help="Export to CSV")):
    """DNS Intelligence & Infrastructure Mapping (DNSDumpster-inspired)."""
    mods = ["DNS", "Server Location (IPInfo)"]
    if subdomains:
        mods.append("subdomains")
    _run_scan_sync(target,
                   modules=mods,
                   export_json=export,
                   export_pdf=pdf,
                   export_csv=csv)


@app.command(rich_help_panel="Security Audit Modules")
def ssl(target: str = typer.Argument(...,
                                     help="Target host (e.g., example.com)"),
        export: Optional[str] = typer.Option(None, "-o")):
    """Inspect SSL/TLS certificates, cipher suites, and protocol versions."""
    _run_scan_sync(target, modules=["SSL"], export_json=export)


@app.command(rich_help_panel="Security Audit Modules")
def headers(target: str = typer.Argument(..., help="Target URL"),
            export: Optional[str] = typer.Option(None, "-o")):
    """Audit HTTP security headers (HSTS, CSP, X-Frame-Options, etc.)."""
    _run_scan_sync(target, modules=["Headers"], export_json=export)


@app.command(rich_help_panel="Security Audit Modules")
def cookies(target: str = typer.Argument(..., help="Target URL"),
            export: Optional[str] = typer.Option(None, "-o")):
    """Audit cookies for Secure, HttpOnly, and SameSite hardening flags."""
    _run_scan_sync(target, modules=["Cookies"], export_json=export)


@app.command(rich_help_panel="Security Audit Modules")
def tech(target: str = typer.Argument(..., help="Target URL"),
         active: bool = typer.Option(
             False,
             "--active",
             "-a",
             help="Enable path exposure and admin panel checks"),
         export: Optional[str] = typer.Option(None, "-o")):
    """Detect web technologies, CMS, frameworks, web servers, and exposed files."""
    _run_scan_sync(target,
                   modules=["Technology"],
                   active_mode=active,
                   export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def whois(target: str = typer.Argument(..., help="Target domain"),
          export: Optional[str] = typer.Option(None, "-o")):
    """Perform WHOIS and RDAP domain registration intelligence lookup."""
    _run_scan_sync(target, modules=["WHOIS"], export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def subdomains(target: str = typer.Argument(..., help="Target domain"),
               export: Optional[str] = typer.Option(None, "-o")):
    """Enumerate public subdomains across 10+ passive OSINT sources."""
    _run_scan_sync(target, modules=["subdomains"], export_json=export)


@app.command(rich_help_panel="Security Audit Modules")
def firewall(target: str = typer.Argument(..., help="Target URL"),
             active: bool = typer.Option(
                 False,
                 "--active",
                 "-a",
                 help="Send non-destructive active trigger probe"),
             export: Optional[str] = typer.Option(None, "-o")):
    """Fingerprint Web Application Firewalls (Cloudflare, AWS WAF, Akamai, Imperva, etc.)."""
    _run_scan_sync(target,
                   modules=["Firewall / WAF Detection"],
                   active_mode=active,
                   export_json=export)


@app.command("broken-links", rich_help_panel="Passive & OSINT Recon")
def broken_links(target: str = typer.Argument(..., help="Target URL"),
                 export: Optional[str] = typer.Option(None, "-o")):
    """High-speed concurrent broken link and resource scanner."""
    _run_scan_sync(target, modules=["Broken Links"], export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def emails(target: str = typer.Argument(..., help="Target URL"),
           export: Optional[str] = typer.Option(None, "-o")):
    """Extract public email addresses and contact information from website assets."""
    _run_scan_sync(target, modules=["emails"], export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def javascript(target: str = typer.Argument(..., help="Target URL"),
               export: Optional[str] = typer.Option(None, "-o")):
    """Analyze JavaScript bundles for exposed APIs, hardcoded secrets, and source maps."""
    _run_scan_sync(target, modules=["javascript"], export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def robots(target: str = typer.Argument(..., help="Target URL"),
           export: Optional[str] = typer.Option(None, "-o")):
    """Parse and audit robots.txt for sensitive hidden directories."""
    _run_scan_sync(target, modules=["robots"], export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def sitemap(target: str = typer.Argument(..., help="Target URL"),
            export: Optional[str] = typer.Option(None, "-o")):
    """Discover and parse sitemap.xml endpoints."""
    _run_scan_sync(target, modules=["sitemap"], export_json=export)


@app.command(rich_help_panel="Security Audit Modules")
def securitytxt(target: str = typer.Argument(..., help="Target URL"),
                export: Optional[str] = typer.Option(None, "-o")):
    """Audit RFC 9116 security.txt policy file."""
    _run_scan_sync(target, modules=["securitytxt"], export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def shodan(target: str = typer.Argument(..., help="Target host or domain"),
           export: Optional[str] = typer.Option(None, "-o")):
    """Query Shodan OSINT for open ports, banners, and known CVEs."""
    _run_scan_sync(target, modules=["Shodan Intelligence"], export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def ipinfo(target: str = typer.Argument(..., help="Target host or IP"),
           export: Optional[str] = typer.Option(None, "-o")):
    """Gather IP geolocation, ASN, and hosting provider metadata."""
    _run_scan_sync(target,
                   modules=["Server Location (IPInfo)"],
                   export_json=export)


@app.command(rich_help_panel="Security Audit Modules")
def csp(target: str = typer.Argument(..., help="Target URL"),
        export: Optional[str] = typer.Option(None, "-o")):
    """Deep audit of Content-Security-Policy rules and directives."""
    _run_scan_sync(target,
                   modules=["Content Security Policy"],
                   export_json=export)


@app.command(rich_help_panel="Security Audit Modules")
def methods(target: str = typer.Argument(..., help="Target URL"),
            export: Optional[str] = typer.Option(None, "-o")):
    """Discover enabled HTTP methods (OPTIONS, TRACE, WebDAV)."""
    _run_scan_sync(target, modules=["HTTP Methods"], export_json=export)


@app.command(rich_help_panel="Security Audit Modules")
def redirects(target: str = typer.Argument(..., help="Target URL"),
              export: Optional[str] = typer.Option(None, "-o")):
    """Inspect HTTP redirect chains and final destination status."""
    _run_scan_sync(target, modules=["Redirects"], export_json=export)


@app.command(rich_help_panel="Passive & OSINT Recon")
def wayback(target: str = typer.Argument(..., help="Target domain"),
            export: Optional[str] = typer.Option(None, "-o")):
    """Retrieve historical archived URLs from Wayback Machine CDX API."""
    _run_scan_sync(target, modules=["wayback"], export_json=export)


# ==========================================================
# Database & History Commands
# ==========================================================


@app.command(rich_help_panel="Reports, History & Web")
def history(limit: int = typer.Option(25,
                                      "--limit",
                                      "-n",
                                      help="Number of past scans to display")):
    """
    List past scan reports indexed in the SQLite database.
    """
    scans = asyncio.run(database.list_scans(limit=limit))
    if not scans:
        console.print("[yellow]No past scans found in database.[/yellow]")
        return

    table = Table(title="Past Scan History", header_style="bold cyan")
    table.add_column("ID", justify="right", style="cyan")
    table.add_column("Target", style="bold white")
    table.add_column("Grade", justify="center")
    table.add_column("Score", justify="right")
    table.add_column("Duration", justify="right")
    table.add_column("Timestamp", style="dim")

    for s in scans:
        grade = s.get("grade") or "N/A"
        grade_style = "bold green" if "A" in grade else (
            "bold yellow" if "B" in grade or "C" in grade else "bold red")
        table.add_row(str(s.get("id")), s.get("target"),
                      f"[{grade_style}]{grade}[/{grade_style}]",
                      f"{s.get('total_score', 0)}/{s.get('max_score', 0)}",
                      f"{s.get('duration', 0.0):.1f}s",
                      s.get("timestamp", "")[:19].replace("T", " "))

    console.print(table)
    console.print(f"[dim]Total records shown: {len(scans)}[/dim]")


@app.command("show-scan", rich_help_panel="Reports, History & Web")
def show_scan(scan_id: int = typer.Argument(
    ..., help="Scan ID from database history")):
    """
    Display summary findings of a past scan from the SQLite database.
    """
    scan_entry = asyncio.run(database.get_scan(scan_id))
    if not scan_entry:
        console.print(
            f"[red][!] Scan ID {scan_id} not found in database.[/red]")
        raise typer.Exit(code=1)

    rep = scan_entry.get("report", {})
    console.rule(
        f"[bold cyan]Scan #{scan_id}: {scan_entry.get('target')}[/bold cyan]")
    console.print(f"[bold]Grade    :[/bold] {rep.get('grade', 'N/A')}")
    console.print(
        f"[bold]Score    :[/bold] {rep.get('total_score')}/{rep.get('max_potential_score')}"
    )
    if rep.get("grading_notes"):
        console.print(
            f"[bold yellow]Notes    :[/bold yellow] {rep.get('grading_notes')}"
        )
    console.print(f"[bold]Timestamp:[/bold] {scan_entry.get('timestamp')}")

    table = Table(title="Module Scores", header_style="bold green")
    table.add_column("Module")
    table.add_column("Score", justify="right")
    table.add_column("Description")

    for m_name, m_data in rep.get("modules", {}).items():
        table.add_row(m_name,
                      f"{m_data.get('score')}/{m_data.get('max_score')}",
                      m_data.get("description", ""))

    console.print(table)


@app.command(rich_help_panel="Reports, History & Web")
def diff(scan_id_1: int = typer.Argument(..., help="Baseline scan ID"),
         scan_id_2: int = typer.Argument(..., help="Comparison scan ID")):
    """
    Compare two saved scans to identify grade deltas, new findings, and resolved findings.
    """
    s1 = asyncio.run(database.get_scan(scan_id_1))
    s2 = asyncio.run(database.get_scan(scan_id_2))
    if not s1 or not s2:
        missing = scan_id_1 if not s1 else scan_id_2
        console.print(
            f"[red][!] Scan ID {missing} not found in database.[/red]")
        raise typer.Exit(code=1)

    r1 = s1.get("report", {})
    r2 = s2.get("report", {})
    score_1 = r1.get("total_score", 0)
    score_2 = r2.get("total_score", 0)
    delta = score_2 - score_1
    delta_str = f"+{delta}" if delta > 0 else str(delta)

    console.rule(
        f"[bold cyan]Scan Diff: #{scan_id_1} -> #{scan_id_2}[/bold cyan]")
    console.print(
        f"[bold]Target :[/bold] {s1.get('target')} vs {s2.get('target')}")
    console.print(
        f"[bold]Grade  :[/bold] {r1.get('grade', 'N/A')} -> {r2.get('grade', 'N/A')}"
    )
    console.print(
        f"[bold]Score  :[/bold] {score_1}/100 -> {score_2}/100 (Delta: {delta_str})"
    )

    def _collect_findings(rep: dict) -> set[tuple[str, str, str]]:
        items = set()
        for mod_name, mod in rep.get("modules", {}).items():
            for f in mod.get("findings", []) or []:
                items.add(
                    (mod_name, str(f.get("severity",
                                         "INFO")), str(f.get("title", ""))))
        return items

    f1 = _collect_findings(r1)
    f2 = _collect_findings(r2)
    new_findings = sorted(f2 - f1)
    resolved_findings = sorted(f1 - f2)

    if new_findings:
        t_new = Table(title="New Findings", header_style="bold red")
        t_new.add_column("Module")
        t_new.add_column("Severity")
        t_new.add_column("Title")
        for m, sev, title in new_findings:
            t_new.add_row(m, sev, title)
        console.print(t_new)

    if resolved_findings:
        t_res = Table(title="Resolved Findings", header_style="bold green")
        t_res.add_column("Module")
        t_res.add_column("Severity")
        t_res.add_column("Title")
        for m, sev, title in resolved_findings:
            t_res.add_row(m, sev, title)
        console.print(t_res)

    if not new_findings and not resolved_findings:
        console.print("[dim]No finding changes between these two scans.[/dim]")


@app.command(rich_help_panel="Reports, History & Web")
def export(scan_id: int = typer.Argument(
    ..., help="Scan ID from database to export"),
           json_file: Optional[str] = typer.Option(None,
                                                   "--json",
                                                   "-j",
                                                   help="Output JSON path"),
           pdf_file: Optional[str] = typer.Option(None,
                                                  "--pdf",
                                                  "-p",
                                                  help="Output PDF path"),
           csv_file: Optional[str] = typer.Option(None,
                                                  "--csv",
                                                  "-c",
                                                  help="Output CSV path")):
    """
    Export a past scan from database to JSON, PDF, or CSV.
    """
    scan_entry = asyncio.run(database.get_scan(scan_id))
    if not scan_entry:
        console.print(f"[red][!] Scan ID {scan_id} not found.[/red]")
        raise typer.Exit(code=1)

    report_dict = scan_entry.get("report", {})
    if json_file:
        import json
        with open(json_file, "w", encoding="utf-8") as f:
            f.write(json.dumps(report_dict, indent=4))
        console.print(f"[green][✓] JSON exported to {json_file}[/green]")

    if csv_file:
        export_to_csv(report_dict, csv_file)
        console.print(f"[green][✓] CSV exported to {csv_file}[/green]")

    if pdf_file:
        success = export_to_pdf(report_dict, pdf_file)
        if success:
            console.print(f"[green][✓] PDF exported to {pdf_file}[/green]")
        else:
            console.print(f"[red][!] PDF generation failed.[/red]")


@app.command("list-modules", rich_help_panel="Core Scanning")
def list_modules():
    """
    List all dynamically loaded scanning modules and their CLI shortcuts.
    """
    table = Table(title="Available Recon Modules & CLI Commands",
                  header_style="bold cyan")
    table.add_column("Module Name", style="cyan")
    table.add_column("Category", style="green")
    table.add_column("CLI Command", style="bold white")

    loaded = load_modules()

    # Map module name to CLI shortcut
    cli_map = {
        "DNS": "octorecon dns <target>",
        "SSL": "octorecon ssl <target>",
        "Headers": "octorecon headers <target>",
        "Cookies": "octorecon cookies <target>",
        "Technology": "octorecon tech <target>",
        "WHOIS": "octorecon whois <target>",
        "subdomains": "octorecon subdomains <target>",
        "Firewall / WAF Detection": "octorecon firewall <target>",
        "Broken Links": "octorecon broken-links <target>",
        "emails": "octorecon emails <target>",
        "javascript": "octorecon javascript <target>",
        "robots": "octorecon robots <target>",
        "sitemap": "octorecon sitemap <target>",
        "securitytxt": "octorecon securitytxt <target>",
        "Shodan Intelligence": "octorecon shodan <target>",
        "Server Location (IPInfo)": "octorecon ipinfo <target>",
        "Content Security Policy": "octorecon csp <target>",
        "HTTP Methods": "octorecon methods <target>",
        "Redirects": "octorecon redirects <target>",
        "wayback": "octorecon wayback <target>",
    }

    for m in loaded:
        cmd_hint = cli_map.get(m.name, f"octorecon module '{m.name}' <target>")
        table.add_row(m.name, m.category, cmd_hint)

    console.print(table)
    console.print(
        f"\n[bold green]Total Modules Loaded: {len(loaded)}[/bold green]")
    console.print(
        "[dim]Tip: You can run any module via [bold]octorecon module <name> <target>[/bold] or its dedicated CLI shortcut.[/dim]"
    )


def _get_lan_ip() -> str:
    """Best-effort detection of the host's primary LAN IPv4 address."""
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


@app.command(rich_help_panel="Reports, History & Web")
def web(
        port: int = typer.Option(WEB_PORT,
                                 "--port",
                                 "-p",
                                 help="Port to run the web server on"),
        host: str = typer.Option(
            WEB_HOST,
            "--host",
            "-H",
            help="Host IP to bind (use 0.0.0.0 for network access)"),
        network: bool = typer.
    Option(
        False,
        "--network",
        "-n",
        help=
        "Bind to 0.0.0.0 so the dashboard is reachable on your local network"),
        reload: bool = typer.Option(True,
                                    "--reload/--no-reload",
                                    help="Enable/disable auto-reload")):
    """
    Start the OctoRecon Web Dashboard on localhost or your local network.
    """
    import uvicorn
    bind_host = "0.0.0.0" if network else host
    lines = [
        "[bold cyan]🐙 OctoRecon V2 Web Dashboard[/bold cyan]",
        "",
    ]
    if bind_host == "0.0.0.0":
        lan_ip = _get_lan_ip()
        lines.append(
            "[bold green]● Status    :[/bold green] Running (Network / LAN)")
        lines.append(
            f"[bold white]● Localhost :[/bold white] [link=http://127.0.0.1:{port}]http://127.0.0.1:{port}[/link]"
        )
        lines.append(
            f"[bold white]● Network   :[/bold white] [link=http://{lan_ip}:{port}]http://{lan_ip}:{port}[/link]"
        )
    else:
        lines.append(
            "[bold green]● Status    :[/bold green] Running (Localhost)")
        lines.append(
            f"[bold white]● URL       :[/bold white] [link=http://{bind_host}:{port}]http://{bind_host}:{port}[/link]"
        )
    lines.append(
        f"[dim]● Reload    : {'Enabled' if reload else 'Disabled'}  |  Press Ctrl+C to stop[/dim]"
    )

    console.print(
        Panel.fit("\n".join(lines), border_style="cyan", padding=(1, 3)))
    uvicorn.run(
        "web.server:app",
        host=bind_host,
        port=port,
        reload=reload,
        log_level="warning",
        access_log=False,
    )


@app.command("help", rich_help_panel="Reports, History & Web")
def help_guide(topic: Optional[str] = typer.Argument(
    None,
    help="Optional topic: scan, modules, waf, ci, web, config",
)):
    """
    Show an interactive-style Quick Start Guide, examples, and topic cheatsheets.
    """
    topics = {
        "scan": (
            "Scanning & Batch Targets",
            [
                ("octorecon scan https://example.com",
                 "Run all 20 modules concurrently"),
                ("octorecon scan https://example.com -m 'ssl,headers,dns'",
                 "Run selected security modules"),
                ("octorecon scan https://example.com --active",
                 "Enable active WAF & exposed path probes"),
                ("octorecon scan -f targets.txt -m 'ssl,headers'",
                 "Batch scan multiple targets from a file"),
                ("octorecon scan https://example.com -o r.json --pdf r.pdf --csv r.csv",
                 "Export JSON, PDF, and CSV reports"),
            ],
        ),
        "modules": (
            "Running Individual Modules",
            [
                ("octorecon list-modules",
                 "List all loaded modules & CLI shortcuts"),
                ("octorecon module ssl example.com",
                 "Run any module by name, slug, or alias"),
                ("octorecon dns example.com --subdomains",
                 "DNS intelligence + passive subdomains"),
                ("octorecon tech https://example.com --active",
                 "Tech stack + active path/admin checks"),
                ("octorecon subdomains example.com",
                 "Passive subdomain discovery (10+ sources)"),
            ],
        ),
        "waf": (
            "WAF Detection & Random User-Agent System",
            [
                ("octorecon firewall https://example.com",
                 "Passive WAF/CDN fingerprinting"),
                ("octorecon firewall https://example.com --active",
                 "Multi-vector XSS/LFI/SQLi + Scanner-UA probe"),
                ("octorecon scan https://example.com --random-agent",
                 "Rotate realistic browser User-Agent & headers (default)"),
                ("octorecon scan https://example.com --no-random-agent",
                 "Use static http.user_agent from config.json"),
            ],
        ),
        "ci": (
            "CI/CD & Automation",
            [
                ("octorecon scan https://example.com --json",
                 "Print clean JSON report to stdout (quiet mode)"),
                ("octorecon scan https://example.com --fail-on B",
                 "Exit code 2 if grade is below B"),
                ("octorecon scan https://example.com --fail-on HIGH",
                 "Exit code 2 if any finding >= HIGH severity"),
                ("octorecon diff 14 15",
                 "Compare two saved scans for score/finding deltas"),
            ],
        ),
        "web": (
            "Web Dashboard & Network Launcher",
            [
                ("octorecon web",
                 "Start Web UI on localhost (127.0.0.1:8000)"),
                ("octorecon web --network --port 9000",
                 "Expose Web UI on your LAN (0.0.0.0:9000)"),
                ("./start.sh",
                 "Auto-create .venv, install deps, launch localhost UI"),
                ("./start.sh --network", "Auto-setup .venv and launch on LAN"),
            ],
        ),
        "config": (
            "Configuration & API Keys (config.json)",
            [
                ("http.random_user_agent: true",
                 "Rotate realistic browser profiles per request"),
                ("http.allow_private_targets: false",
                 "SSRF protection on Web Dashboard"),
                ("http.module_timeout: 60",
                 "Per-module execution timeout in seconds"),
                ("api_keys.shodan / api_keys.ipinfo",
                 "Optional OSINT keys for Shodan & IPInfo"),
                ("api_keys.alienvault / api_keys.urlscan",
                 "Optional keys to avoid subdomain API rate limits"),
            ],
        ),
    }

    if topic:
        key = topic.strip().lower()
        if key not in topics:
            console.print(
                f"[red][!] Unknown help topic '{topic}'.[/red] Available topics: {', '.join(topics.keys())}"
            )
            raise typer.Exit(code=1)
        title, rows = topics[key]
        table = Table(title=f"OctoRecon Help: {title}",
                      header_style="bold cyan")
        table.add_column("Command / Setting", style="bold green")
        table.add_column("Description", style="white")
        for cmd, desc in rows:
            table.add_row(cmd, desc)
        console.print(table)
        return

    console.print(
        Panel.fit(
            "[bold cyan]🐙 OctoRecon V2[/bold cyan] — Concurrent Web Reconnaissance & Security Grading\n"
            "[dim]Run [bold]octorecon --help[/bold] for all commands, or [bold]octorecon help <topic>[/bold] for guides.[/dim]",
            border_style="cyan",
        ))

    quick = Table(title="Quick Start Examples",
                  header_style="bold green",
                  show_lines=False)
    quick.add_column("Use Case", style="cyan")
    quick.add_column("Command", style="bold white")
    quick.add_row("Full Passive Scan", "octorecon scan https://example.com")
    quick.add_row(
        "Active Security Audit",
        "octorecon scan https://example.com -m 'ssl,headers,csp,cookies,firewall,tech' --active"
    )
    quick.add_row("Single Module",
                  "octorecon firewall https://example.com --active")
    quick.add_row("CI/CD Policy Gate",
                  "octorecon scan https://example.com --fail-on B --json")
    quick.add_row("Compare Past Scans", "octorecon diff <id1> <id2>")
    quick.add_row("Web Dashboard (LAN)", "octorecon web --network")
    console.print(quick)

    console.print(
        f"[bold yellow]Help Topics:[/bold yellow] {', '.join(topics.keys())}  "
        "[dim](e.g. octorecon help waf)[/dim]")
    console.print("[bold yellow]Other Views:[/bold yellow] "
                  "[white]octorecon -h[/white] (grouped command list) | "
                  "[white]octorecon list-modules[/white] (all 20 modules)")


if __name__ == "__main__":
    app()
