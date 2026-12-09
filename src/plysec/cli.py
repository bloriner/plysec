"""Rich + Typer CLI entrypoint for PlySec."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .cbom import generate_cbom
from .fixer import generate_patch_for_path
from .github_scan import GitHubScanError, is_github_target, scan_github_repo_sync
from .hndl import evaluate_hndl
from .mcp_server import serve_stdio
from .models import Finding, ScanReport, Severity
from .sarif import generate_sarif, shield_badge_md
from .scanner import CryptoScanner
from .simulate import simulate_break
from .vault import Vault

app = typer.Typer(
    name="plysec",
    help="Zero-Trust CBOM, HNDL Quantum Risk & Post-Quantum Crypto-Agility Scanner + Matryoshka AEAD Vault.",
    no_args_is_help=True,
)
console = Console()

_SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold black on yellow",
    Severity.AGILITY_DEBT: "bold white on blue",
}


def _score_color(score: int) -> str:
    if score >= 85:
        return "bright_green"
    if score >= 60:
        return "yellow"
    return "bright_red"


def _render_report(report: ScanReport, hndl: dict | None = None) -> None:
    score_style = _score_color(report.agility_score)
    crit = report.counts_by_severity.get(Severity.CRITICAL.value, 0)
    high = report.counts_by_severity.get(Severity.HIGH.value, 0)
    debt = report.counts_by_severity.get(Severity.AGILITY_DEBT.value, 0)

    summary = Text()
    summary.append("Crypto-Agility Score: ", style="bold white")
    summary.append(f"{report.agility_score}/100 (Grade {report.grade})", style=f"bold {score_style}")
    summary.append(f"   |   Files Scanned: {report.scanned_files}\n", style="dim white")
    summary.append("Findings: ", style="bold white")
    summary.append(f"CRITICAL: {crit}", style="bold red")
    summary.append("  |  ", style="dim")
    summary.append(f"HIGH (PQC/Legacy): {high}", style="bold yellow")
    summary.append("  |  ", style="dim")
    summary.append(f"AGILITY_DEBT: {debt}\n", style="bold cyan")
    summary.append(
        f"Estimated Remediation: {report.estimated_remediation_hours} hrs "
        f"(~${report.estimated_remediation_cost_usd:,} USD)",
        style="white",
    )
    if hndl:
        mosca_style = "bold red" if hndl["mosca_status"] != "SAFE" else "bold green"
        summary.append("\nHNDL Mosca Verdict: ", style="bold white")
        summary.append(hndl["mosca_status"], style=mosca_style)
        summary.append(f" - {hndl['headline']}", style="dim white")

    console.print(
        Panel(
            summary,
            title=f"[bold cyan]PlySec Zero-Trust Audit[/bold cyan] - [dim]{report.target}[/dim]",
            border_style="cyan",
            padding=(1, 2),
        )
    )

    if not report.findings:
        console.print(
            Panel(
                "[bold green]Zero cryptographic exposures or agility debt detected.[/bold green]",
                border_style="green",
            )
        )
        return

    table = Table(
        title="Cryptographic Exposure & Agility Debt Findings",
        box=box.ROUNDED,
        show_lines=True,
        header_style="bold cyan",
    )
    table.add_column("Location", style="white", no_wrap=False, max_width=32)
    table.add_column("Severity", justify="center", width=14)
    table.add_column("Primitive / Finding", style="bold white", max_width=30)
    table.add_column("Recommended Fix", style="green", max_width=48)

    for finding in report.findings:
        sev_badge = Text(f" {finding.severity.value} ", style=_SEVERITY_STYLES[finding.severity])
        table.add_row(
            f"{finding.file_path}:{finding.line}",
            sev_badge,
            f"{finding.primitive}\n[dim]{finding.rule_id} ({finding.reference})[/dim]",
            finding.remediation,
        )

    console.print(table)
    console.print(
        Panel(
            "[bold]Next Steps:[/bold]\n"
            "  1. Generate policy config: [cyan]plysec init[/cyan]\n"
            "  2. Preview safe auto-fixes: [cyan]plysec fix <path>[/cyan]\n"
            "  3. Export CycloneDX CBOM: [cyan]plysec scan <path> --cbom cbom.json[/cyan]\n"
            "  4. Export SARIF for GitHub: [cyan]plysec scan <path> --sarif findings.sarif[/cyan]",
            title="Remediation Playbook",
            border_style="blue",
        )
    )


def _report_from_gh_result(gh_data: dict) -> ScanReport:
    findings = [
        Finding(
            rule_id=f["rule_id"],
            title=f["title"],
            severity=Severity(f["severity"]),
            category=f["category"],
            primitive=f["primitive"],
            file_path=f["file_path"],
            line=f["line"],
            column=f["column"],
            snippet=f["snippet"],
            remediation=f["remediation"],
            remediation_hours=float(f["remediation_hours"]),
            reference=f["reference"],
        )
        for f in gh_data["findings"]
    ]
    return ScanReport(
        target=gh_data["target"],
        scanned_files=gh_data["scanned_files"],
        findings=findings,
        agility_score=gh_data["score"],
        grade=gh_data["grade"],
        estimated_remediation_hours=gh_data["estimated_remediation_hours"],
        estimated_remediation_cost_usd=gh_data["estimated_remediation_cost_usd"],
        counts_by_severity=gh_data["counts_by_severity"],
    )


@app.command()
def scan(
    target: str = typer.Argument(
        ...,
        help="Local path OR GitHub repository (e.g. ./src, gh:owner/repo, or https://github.com/owner/repo).",
    ),
    cbom: Optional[Path] = typer.Option(None, "--cbom", help="Write CycloneDX CBOM JSON to this file."),
    sarif: Optional[Path] = typer.Option(None, "--sarif", help="Write SARIF 2.1.0 output for GitHub Code Scanning."),
    badge: bool = typer.Option(False, "--badge", help="Print a Markdown shield badge for the README."),
    json_output: bool = typer.Option(False, "--json", help="Print JSON scan report to stdout."),
    hndl_horizon: float = typer.Option(
        4.0,
        "--hndl-horizon",
        min=0.5,
        max=30.0,
        help="Quantum horizon Z (years) for Mosca HNDL risk calculation.",
    ),
    fail_under: Optional[int] = typer.Option(
        None,
        "--fail-under",
        min=0,
        max=100,
        help="Exit with code 1 if Crypto-Agility Score is below threshold.",
    ),
) -> None:
    """Scan a local repository or public GitHub repo for crypto exposure, HNDL risk & agility debt."""
    repo_slug: str | None = None

    if is_github_target(target):
        try:
            gh_data = scan_github_repo_sync(target, quantum_horizon_years=hndl_horizon)
        except GitHubScanError as exc:
            console.print(f"[bold red]GitHub Scan Error:[/bold red] {exc}")
            raise typer.Exit(code=2) from exc
        report = _report_from_gh_result(gh_data)
        hndl = gh_data["hndl"]
        repo_slug = gh_data["repo"]
    else:
        path = Path(target)
        if not path.exists():
            console.print(f"[bold red]Error:[/bold red] Path does not exist: {path}")
            raise typer.Exit(code=2)
        scanner = CryptoScanner()
        report = scanner.scan_path(path)
        hndl = evaluate_hndl(report, quantum_horizon_years=hndl_horizon)

    if cbom is not None:
        cbom_doc = generate_cbom(report, tool_version=__version__)
        cbom.parent.mkdir(parents=True, exist_ok=True)
        cbom.write_text(json.dumps(cbom_doc, indent=2), encoding="utf-8")
        if not json_output:
            console.print(f"[green]Exported CycloneDX CBOM to[/green] [bold]{cbom}[/bold]")

    if sarif is not None:
        sarif_doc = generate_sarif(report, tool_version=__version__)
        sarif.parent.mkdir(parents=True, exist_ok=True)
        sarif.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
        if not json_output:
            console.print(f"[green]Exported SARIF 2.1.0 to[/green] [bold]{sarif}[/bold]")

    if json_output:
        payload = {**report.to_dict(), "hndl": hndl}
        typer.echo(json.dumps(payload, indent=2))
    else:
        _render_report(report, hndl=hndl)
        if badge:
            badge_md = shield_badge_md(report.agility_score, repo=repo_slug)
            console.print(Panel(badge_md, title="README Shield Badge (Markdown)", border_style="green"))

    if fail_under is not None and report.agility_score < fail_under:
        raise typer.Exit(code=1)


@app.command()
def simulate(
    path: Path = typer.Argument(..., help="Directory or file path to simulate against."),
    break_algo: str = typer.Option(..., "--break", help="Algorithm to simulate breaking (e.g. ML-KEM, RSA-2048, MD5)."),
) -> None:
    """Simulate the blast radius if a specific algorithm breaks today."""
    if not path.exists():
        console.print(f"[bold red]Error:[/bold red] Path does not exist: {path}")
        raise typer.Exit(code=2)

    console.print(f"[bold cyan]Scanning[/bold cyan] {path} ...", end=" ")
    scanner = CryptoScanner()
    report = scanner.scan_path(path)
    console.print("[bold green]done.[/bold green]")

    result = simulate_break(report, break_algo)

    risk_color = {
        "CRITICAL": "bold white on red",
        "HIGH": "bold black on yellow",
        "MEDIUM": "bold white on dark_orange",
        "NONE": "bold green",
    }.get(result["risk_level"], "white")

    summary = Text()
    summary.append("Algorithm: ", style="bold white")
    summary.append(f"{break_algo}\n", style="bold cyan")
    summary.append("Risk Level: ", style="bold white")
    summary.append(f" {result['risk_level']} ", style=risk_color)
    summary.append(f"\n\n{result['summary']}\n", style="white")
    summary.append("\nBlast Radius: ", style="bold white")
    summary.append(f"{result['blast_radius_pct']}%", style="bold red" if result["blast_radius_pct"] > 0 else "green")
    summary.append(f"  ({result['affected_file_count']}/{result['total_files']} files)\n", style="dim")
    summary.append("Affected Findings: ", style="bold white")
    summary.append(f"{result['affected_finding_count']}", style="bold yellow")
    summary.append(f"  ({result['finding_impact_pct']}% of total findings)\n", style="dim")

    console.print(Panel(summary, title=f"[bold red]Blast-Radius Simulation[/bold red]: {break_algo}", border_style="red", padding=(1, 2)))

    if result["affected_lines"]:
        table = Table(title="Exposed Locations", box=box.ROUNDED, header_style="bold red")
        table.add_column("File", style="white", max_width=50)
        table.add_column("Line", justify="right", style="yellow", width=6)
        table.add_column("Primitive", style="bold red", max_width=40)
        for entry in result["affected_lines"]:
            table.add_row(entry["file"], str(entry["line"]), entry["primitive"])
        console.print(table)


@app.command()
def fix(
    path: Path = typer.Argument(..., help="Directory or file path to generate safe patches for."),
    apply: bool = typer.Option(False, "--apply", help="Write mechanical fixes to disk (dry-run by default)."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write unified diff to a .patch file."),
) -> None:
    """Preview (or apply) safe mechanical cryptographic fixes as a unified diff."""
    if not path.exists():
        console.print(f"[bold red]Error:[/bold red] Path does not exist: {path}")
        raise typer.Exit(code=2)

    result = generate_patch_for_path(path, apply=apply)
    if output is not None and result["unified_diff"]:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(result["unified_diff"], encoding="utf-8")
        console.print(f"[green]Wrote unified patch to[/green] [bold]{output}[/bold]")

    status = "APPLIED" if apply else "DRY-RUN PREVIEW"
    console.print(
        Panel(
            f"[bold]{status}[/bold] - Auto-fixable changes: [green]{result['auto_fixable_count']}[/green] | "
            f"Vault architectural migrations needed: [yellow]{result['manual_migration_count']}[/yellow]",
            title="[bold cyan]PlySec Auto-Fix Patcher[/bold cyan]",
            border_style="cyan",
        )
    )
    if result["unified_diff"]:
        typer.echo(result["unified_diff"])
    else:
        console.print("[dim]No mechanical line patches generated.[/dim]")


@app.command()
def mcp() -> None:
    """Start the PlySec MCP stdio JSON-RPC server for AI coding agents."""
    serve_stdio()


@app.command()
def init(
    output: Path = typer.Option(Path("plysec.yaml"), "--output", "-o", help="Policy file path."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing policy file."),
) -> None:
    """Create a starter `plysec.yaml` Matryoshka AEAD policy file."""
    if output.exists() and not force:
        console.print(f"[yellow]Policy file already exists:[/yellow] {output} (use --force to overwrite)")
        raise typer.Exit(code=1)

    template = (
        "version: 1\n"
        'active_key_version: "v1"\n'
        "layers:\n"
        '  - "aes-256-gcm"\n'
        '  - "chacha20-poly1305"\n'
        "keys:\n"
        '  v1: "env:PLYSEC_MASTER_KEY_V1"\n'
    )
    output.write_text(template, encoding="utf-8")
    console.print(f"[green]Created PlySec policy at[/green] [bold]{output}[/bold]")
    console.print("Generate a master key with: [cyan]plysec keygen[/cyan]")


@app.command()
def keygen() -> None:
    """Generate a 256-bit URL-safe base64 master key for `plysec.yaml`."""
    typer.echo(Vault.generate_master_key())


@app.command()
def version() -> None:
    """Display installed PlySec version."""
    typer.echo(f"plysec {__version__}")


def main() -> None:
    """Console script entrypoint."""
    app()


if __name__ == "__main__":
    main()
