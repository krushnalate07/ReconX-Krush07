
import json
from pathlib import Path

from rich.console import Console
from rich.table import Table

console = Console()

DATA_DIR = (
    Path(__file__).resolve().parent.parent
    / "data" / "osint"
)


def load_dataset(filename):
    path = DATA_DIR / filename

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def passive_recon():

    console.print(
        "\n[bold cyan]Starting Passive Reconnaissance...[/bold cyan]"
    )

    console.print(
        "[yellow]Mode: Offline OSINT Sample Dataset[/yellow]"
    )

    try:
        whois = load_dataset("whois.json")
        crtsh = load_dataset("crtsh.json")
        shodan = load_dataset("shodan.json")
        vt = load_dataset("virustotal.json")

    except (OSError, ValueError) as error:
        console.print(f"[red]Dataset Error: {error}[/red]")
        return

    # WHOIS Analysis

    table = Table(title="WHOIS Information")

    table.add_column("Property", style="cyan")
    table.add_column("Result")

    for key in [
        "domain",
        "registrar",
        "creation_date",
        "expiration_date"
    ]:
        table.add_row(
            key.replace("_", " ").title(),
            str(whois.get(key, "Unknown"))
        )

    table.add_row(
        "Name Servers",
        ", ".join(whois.get("name_servers", []))
    )

    console.print(table)

    # Certificate Transparency Analysis

    domains = set()

    for record in crtsh:
        for name in record.get("name_value", "").splitlines():
            name = name.strip().lower()

            if name:
                domains.add(name)

    table = Table(
        title="Certificate Transparency Analysis"
    )

    table.add_column("Domain", style="cyan")
    table.add_column("Status")

    for domain in sorted(domains):
        table.add_row(domain, "[green]Sample Record[/green]")

    console.print(table)

    # Shodan Dataset Analysis

    table = Table(title="Shodan Data Analysis")

    table.add_column("Property", style="cyan")
    table.add_column("Result")

    table.add_row(
        "IP Address",
        shodan.get("ip_str", "Unknown")
    )

    table.add_row(
        "Organization",
        shodan.get("organization", "Unknown")
    )

    table.add_row(
        "Reported Ports",
        ", ".join(map(str, shodan.get("ports", [])))
    )

    console.print(table)

    # VirusTotal Dataset Analysis

    table = Table(title="VirusTotal Data Analysis")

    table.add_column("Category", style="cyan")
    table.add_column("Count")

    stats = vt.get("last_analysis_stats", {})

    for category, count in stats.items():
        table.add_row(category.title(), str(count))

    console.print(table)

    # GHDB Reference

    console.print("\n[bold cyan]GHDB Reference[/bold cyan]")

    console.print(
        "Google Hacking Database: "
        "https://www.exploit-db.com/google-hacking-database"
    )

    # Summary

    console.print("\n[bold cyan]OSINT Summary[/bold cyan]")

    console.print("Datasets Processed: 4")
    console.print(f"Unique Domains: {len(domains)}")

    console.print(
        f"Reported Ports: {len(shodan.get('ports', []))}"
    )

    console.print("External API Requests: 0")
    console.print("Active Target Requests: 0")

    console.print(
        "\n[green]Passive reconnaissance analysis completed.[/green]"
    )

    console.print(
        "[yellow]Results are from simulated datasets, "
        "not live external services.[/yellow]"
    )


if __name__ == "__main__":
    passive_recon()
