
from time import perf_counter

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from modules.passive_recon import passive_recon
from modules.active_recon import analyze_active
from modules.dns_enum import analyze_dns
from modules.subdomains import discover_subdomains
from modules.technology import detect_technology
from modules.security_headers import analyze_headers
from modules.ssl_tls import analyze_ssl
from modules.waf_detect import detect_waf
from modules.network_scan import analyze_network
from modules.load_balancer import analyze_load_balancer

console = Console()

HTTP_LAB = "http://127.0.0.1:8000"
HTTPS_LAB = "https://127.0.0.1:8443"
WAF_LAB = "http://127.0.0.1:8080"


def full_recon():

    start_time = perf_counter()

    console.print(
        Panel(
            "[bold cyan]ReconX Full Reconnaissance[/bold cyan]\n"
            "[green]Mode: Authorized Local Lab[/green]\n"
            "[yellow]Includes live and simulated results[/yellow]",
            border_style="cyan"
        )
    )

    tasks = [
        ("Passive Reconnaissance", "Offline OSINT",
         passive_recon, ()),

        ("DNS Enumeration", "Live Local Lab",
         analyze_dns, (HTTP_LAB,)),

        ("Subdomain Discovery", "Live Local Lab",
         discover_subdomains, (HTTP_LAB,)),

        ("Active Reconnaissance", "Live Local Lab",
         analyze_active, (HTTPS_LAB,)),

        ("Technology Fingerprinting", "Live Local Lab",
         detect_technology, (HTTPS_LAB,)),

        ("Security Headers", "Live Local Lab",
         analyze_headers, (HTTPS_LAB,)),

        ("SSL/TLS Assessment", "Live Local Lab",
         analyze_ssl, (HTTPS_LAB,)),

        ("WAF Detection", "Simulation",
         detect_waf, (WAF_LAB,)),

        ("Network & Port Analysis", "Live Local Lab",
         analyze_network, ()),

        ("Load Balancer Analysis", "Simulation",
         analyze_load_balancer, ())
    ]

    summary = Table(
        title="Full Reconnaissance Summary",
        border_style="cyan"
    )

    summary.add_column("No.", style="cyan")
    summary.add_column("Module")
    summary.add_column("Mode")
    summary.add_column("Execution")
    summary.add_column("Duration")

    returned = 0
    errors = 0

    for index, (name, mode, function, args) in enumerate(
        tasks, start=1
    ):

        console.rule(
            f"[bold cyan]{index}/{len(tasks)} - {name}"
        )

        module_start = perf_counter()

        try:
            function(*args)

            status = "[green]Returned[/green]"
            returned += 1

        except Exception as error:

            status = "[red]Exception[/red]"
            errors += 1

            console.print(
                f"Module error: {error}",
                style="red",
                markup=False
            )

        duration = perf_counter() - module_start

        summary.add_row(
            str(index),
            name,
            mode,
            status,
            f"{duration:.2f} s"
        )

    total_duration = perf_counter() - start_time

    console.print()
    console.print(summary)

    console.print("\n[bold cyan]Execution Summary[/bold cyan]")
    console.print(f"Total Modules: {len(tasks)}")
    console.print(f"[green]Modules Returned: {returned}[/green]")
    console.print(f"[red]Module Exceptions: {errors}[/red]")
    console.print(f"Total Duration: {total_duration:.2f} seconds")

    console.print(
        "\n[green]Full reconnaissance workflow finished.[/green]"
    )

    console.print(
        "[yellow]Module return does not guarantee scan success.[/yellow]"
    )

    console.print(
        "[yellow]Simulated findings are not verified "
        "production security findings.[/yellow]"
    )


if __name__ == "__main__":
    full_recon()
