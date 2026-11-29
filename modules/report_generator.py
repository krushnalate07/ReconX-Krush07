
import json
import re
import subprocess
import sys

from datetime import datetime
from pathlib import Path
from time import perf_counter
from html import escape

from rich.console import Console
from rich.table import Table
from rich.panel import Panel


console = Console()

PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_DIR / "reports"

VERSION = "2.3.0"

ANSI_PATTERN = re.compile(
    r"\x1B\[[0-?]*[ -/]*[@-~]"
)


def clean_output(output):

    return ANSI_PATTERN.sub("", output)


def generate_report():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    now = datetime.now().astimezone()

    timestamp = now.strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    scan_date = now.isoformat(
        timespec="seconds"
    )

    base_name = f"reconx_report_{timestamp}"

    console.print(
        Panel(
            "[bold cyan]ReconX Report Generator[/bold cyan]\n"
            "[green]Mode: Authorized Local Lab[/green]\n"
            "[yellow]Includes live and simulated results[/yellow]",
            border_style="cyan"
        )
    )

    console.print(
        "[cyan]Collecting Full Reconnaissance output...[/cyan]"
    )

    start_time = perf_counter()

    try:

        process = subprocess.run(
            [
                sys.executable,
                "-m",
                "modules.full_recon"
            ],
            cwd=PROJECT_DIR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120
        )

    except (
        subprocess.TimeoutExpired,
        OSError
    ) as error:

        console.print(
            f"Report collection failed: {error}",
            style="red",
            markup=False
        )

        return

    duration = perf_counter() - start_time

    output = clean_output(process.stdout)
    error_output = clean_output(process.stderr)

    execution_status = (
        "Process Completed"
        if process.returncode == 0
        else "Process Failed"
    )

    report_data = {
        "framework": "ReconX",
        "version": VERSION,
        "generated_at": scan_date,
        "scope": "Authorized Local Lab",
        "execution_status": execution_status,
        "return_code": process.returncode,
        "duration_seconds": round(duration, 3),
        "result_types": [
            "Live Local Lab",
            "Offline OSINT",
            "Simulation"
        ],
        "limitations": [
            "Module return does not guarantee scan success.",
            "Offline OSINT datasets are simulated.",
            "WAF and load balancer results are simulations.",
            "Results are not verified production security findings."
        ],
        "reconnaissance_output": output,
        "error_output": error_output
    }

    json_path = REPORT_DIR / f"{base_name}.json"
    txt_path = REPORT_DIR / f"{base_name}.txt"
    html_path = REPORT_DIR / f"{base_name}.html"

    # JSON Report

    json_path.write_text(
        json.dumps(
            report_data,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    # TXT Report

    txt_report = (
        "=" * 65 + "\n"
        "RECONX RECONNAISSANCE REPORT\n"
        + "=" * 65 + "\n\n"
        f"Version: {VERSION}\n"
        f"Generated: {scan_date}\n"
        "Scope: Authorized Local Lab\n"
        f"Execution: {execution_status}\n"
        f"Return Code: {process.returncode}\n"
        f"Duration: {duration:.3f} seconds\n\n"
        "LIMITATIONS\n"
        + "-" * 65 + "\n"
        + "\n".join(report_data["limitations"])
        + "\n\n"
        "RECONNAISSANCE RESULTS\n"
        + "-" * 65 + "\n"
        + output
        + "\n\nERROR OUTPUT\n"
        + "-" * 65 + "\n"
        + (error_output or "No stderr output")
    )

    txt_path.write_text(
        txt_report,
        encoding="utf-8"
    )

    # HTML Report

    html_report = f"""
<!DOCTYPE html>
<html lang="en">
<head>

<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1.0">

<title>ReconX Security Report</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    background: #0b1120;
    color: #e2e8f0;
    font-family: Arial, sans-serif;
    margin: 0;
    padding: 30px;
}}

.container {{
    max-width: 1200px;
    margin: auto;
}}

.header {{
    background: #111827;
    border: 1px solid #334155;
    border-left: 5px solid #22c55e;
    padding: 30px;
    border-radius: 10px;
    margin-bottom: 25px;
}}

h1 {{
    color: #22c55e;
    margin: 0;
    font-size: 42px;
}}

h2 {{
    color: #38bdf8;
}}

.subtitle {{
    color: #94a3b8;
}}

.grid {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(220px, 1fr));
    gap: 15px;
    margin-bottom: 25px;
}}

.card {{
    background: #111827;
    border: 1px solid #334155;
    border-radius: 10px;
    padding: 20px;
}}

.label {{
    color: #94a3b8;
    font-size: 14px;
}}

.value {{
    color: #38bdf8;
    font-size: 22px;
    font-weight: bold;
    overflow-wrap: anywhere;
}}

.warning {{
    background: #292113;
    border-left: 4px solid #f59e0b;
    padding: 20px;
    margin-bottom: 25px;
    border-radius: 8px;
}}

pre {{
    background: #020617;
    border: 1px solid #334155;
    padding: 20px;
    border-radius: 8px;
    overflow-x: auto;
    color: #cbd5e1;
    font-size: 14px;
    line-height: 1.6;
}}

footer {{
    text-align: center;
    color: #94a3b8;
    margin-top: 30px;
    padding: 20px;
    border-top: 1px solid #334155;
}}

</style>

</head>

<body>

<div class="container">

    <div class="header">

        <h1>ReconX</h1>

        <h2>Automated Reconnaissance Report</h2>

        <p class="subtitle">
            Web Application Reconnaissance Framework
        </p>

        <p>Version: {VERSION}</p>

        <p>Generated: {escape(scan_date)}</p>

    </div>

    <div class="grid">

        <div class="card">
            <p class="label">Execution Status</p>
            <p class="value">
                {escape(execution_status)}
            </p>
        </div>

        <div class="card">
            <p class="label">Execution Duration</p>
            <p class="value">
                {duration:.3f} seconds
            </p>
        </div>

        <div class="card">
            <p class="label">Assessment Scope</p>
            <p class="value">
                Local Lab
            </p>
        </div>

        <div class="card">
            <p class="label">Process Return Code</p>
            <p class="value">
                {process.returncode}
            </p>
        </div>

    </div>

    <div class="warning">

        <h2>Assessment Limitations</h2>

        <ul>
            <li>
                For authorized local lab testing only.
            </li>

            <li>
                Passive OSINT uses offline sample datasets.
            </li>

            <li>
                WAF and load balancer findings are simulated.
            </li>

            <li>
                Process completion does not guarantee
                individual scan success.
            </li>

            <li>
                Results are not verified production
                security findings.
            </li>
        </ul>

    </div>

    <h2>Full Reconnaissance Results</h2>

    <pre>{escape(output)}</pre>

    <h2>Error Output</h2>

    <pre>{escape(error_output or "No stderr output")}</pre>

    <footer>

        ReconX v{VERSION}<br>

        Automated Web Application
        Reconnaissance Framework<br>

        For Authorized Security Testing Only

    </footer>

</div>

</body>
</html>
"""

    html_path.write_text(
        html_report,
        encoding="utf-8"
    )

    # Display generated reports

    table = Table(
        title="Generated ReconX Reports",
        border_style="cyan"
    )

    table.add_column("Format", style="cyan")
    table.add_column("Filename")
    table.add_column("Size")
    table.add_column("Status")

    for file_type, path in [
        ("HTML", html_path),
        ("JSON", json_path),
        ("TXT", txt_path)
    ]:

        size = path.stat().st_size / 1024

        table.add_row(
            file_type,
            path.name,
            f"{size:.2f} KB",
            "[green]Created[/green]"
        )

    console.print()
    console.print(table)

    console.print(
        "\n[bold cyan]Report Generation Summary[/bold cyan]"
    )

    console.print(
        f"Reports Generated: 3"
    )

    console.print(
        f"Execution Status: {execution_status}"
    )

    console.print(
        f"Duration: {duration:.3f} seconds"
    )

    console.print(
        f"Report Directory: {REPORT_DIR}",
        markup=False
    )

    console.print(
        "\n[green]Report generation completed.[/green]"
    )

    console.print(
        "[yellow]Review individual module results "
        "before drawing security conclusions.[/yellow]"
    )


if __name__ == "__main__":

    generate_report()
