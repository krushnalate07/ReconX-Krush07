

from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt

from utils.validator import validate_target

from modules.passive_recon import passive_recon
from modules.active_recon import analyze_active
from modules.dns_enum import analyze_dns
from modules.subdomains import discover_subdomains
from modules.technology import detect_technology
from modules.security_headers import analyze_headers
from modules.ssl_tls import analyze_ssl
from modules.waf_detect import detect_waf
from modules.load_balancer import analyze_load_balancer
from modules.network_scan import analyze_network
from modules.full_recon import full_recon
from modules.report_generator import generate_report
from modules.live_report import run_live_report

console = Console()

VERSION = "3.0-beta.1"

MODULES = {
    "01": run_live_report,
    "02": passive_recon,
    "03": analyze_active,
    "04": analyze_dns,
    "05": discover_subdomains,
    "06": detect_technology,
    "07": analyze_headers,
    "08": analyze_ssl,
    "09": detect_waf,
    "10": analyze_network,
    "11": full_recon,
    "12": generate_report,
    "13": analyze_load_balancer,
    "14": lambda: run_application_assessment(),
    "15": lambda: run_source_review(),
}


def run_application_assessment():
    from modules.application_assessment import run_assessment
    console.print("[cyan]Using local OWASP Juice Shop lab[/cyan]")
    run_assessment()


def run_source_review():
    import json
    from modules.source_security import assess_source, SOURCE

    if not SOURCE.is_dir():
        console.print("[red]Source review directory unavailable.[/red]")
        return

    result = assess_source()

    directory = Path("reports")
    directory.mkdir(exist_ok=True)

    path = directory / "source_security_review.json"
    path.write_text(
        json.dumps(result, indent=4),
        encoding="utf-8"
    )

    console.print("Files scanned:", result["files_scanned"])
    console.print("Files skipped:", result["files_skipped"])
    console.print("Review candidates:", result["review_candidates"])
    console.print("Confirmed vulnerabilities: 0")
    console.print("[yellow]Manual verification required[/yellow]")
    console.print(f"Report: {path}")


def banner():

    console.clear()

    logo = r"""
 ____                      __  __
|  _ \ ___  ___ ___  _ __  \ \/ /
| |_) / _ \/ __/ _ \| '_ \  \  /
|  _ <  __/ (_| (_) | | | | /  \
|_| \_\___|\___\___/|_| |_/_/\_\
"""

    console.print(
        logo,
        style="bold green",
        markup=False
    )

    console.print(
        "Krushna Rameshwar Late",
        style="bold cyan",
        markup=False
    )

    console.print(
        Panel(
            "[bold cyan]Automated Web Application "
            "Reconnaissance Framework[/bold cyan]\n"
            f"Version: {VERSION}\n"
            "[green]Lab HTTP/HTTPS | Live HTTPS[/green]\n"
            "[green]Passive & Active Reconnaissance[/green]\n"
            "[green]Live DNS & Certificate Metadata[/green]\n"
            "[green]WAF & Load Balancer Lab Analysis[/green]\n"
            "[green]Lab Network & TCP Port Analysis[/green]\n"
            "[green]Integrated Lab & Live Reconnaissance[/green]\n"
            "[green]HTML, JSON & TXT Report Generation[/green]\n"
            "[green]Application & Source Security Assessment[/green]\\n"
            "[yellow]For Authorized Security Testing Only[/yellow]",
            border_style="green"
        )
    )


def show_menu():

    table = Table(
        title="ReconX Main Menu",
        border_style="cyan"
    )

    table.add_column("Option", style="green")
    table.add_column("Reconnaissance Module")
    table.add_column("Status")

    options = [
        ("01", "Live Reconnaissance & Reports"),
        ("02", "Passive Reconnaissance"),
        ("03", "Active Reconnaissance"),
        ("04", "DNS Enumeration"),
        ("05", "Subdomain Discovery"),
        ("06", "Technology Fingerprinting"),
        ("07", "Security Headers Analysis"),
        ("08", "SSL/TLS Assessment"),
        ("09", "WAF Detection"),
        ("10", "Network & Port Analysis"),
        ("11", "Full Reconnaissance"),
        ("12", "Generate Report"),
        ("13", "Load Balancer Analysis"),
        ("14", "Application Security Assessment"),
        ("15", "Source Code Security Review"),
        ("00", "Exit")
    ]

    for number, name in options:

        if number == "02":
            status = "[green]Offline OSINT[/green]"

        elif number in ("03", "04", "05", "10"):
            status = "[green]Live Lab[/green]"

        elif number == "11":
            status = "[green]Full Lab[/green]"

        elif number == "12":
            status = "[green]Available[/green]"

        elif number in ("09", "13"):
            status = "[green]Lab Mode[/green]"

        elif number == "14":
            status = "[green]Application Lab[/green]"

        elif number == "15":
            status = "[green]Static Review[/green]"

        elif number in MODULES or number == "00":
            status = "[green]Available[/green]"

        else:
            status = "[yellow]Coming Soon[/yellow]"

        table.add_row(number, name, status)

    console.print(table)


def main():

    while True:

        banner()
        show_menu()

        choice = Prompt.ask(
            "[bold green]ReconX ~ Select Option[/bold green]",
            choices=[f"{i:02d}" for i in range(16)]
        )

        if choice == "00":

            console.print(
                "[yellow]Exiting ReconX. Goodbye![/yellow]"
            )

            break

        if choice not in MODULES:

            console.print(
                "[yellow]Module under development...[/yellow]"
            )

            input("\nPress Enter to continue...")
            continue

        try:

            if choice == "02":

                console.print(
                    "[cyan]Using offline OSINT sample datasets[/cyan]"
                )

                passive_recon()

            elif choice in ("04", "05"):

                console.print(
                    "[cyan]Using configured local DNS lab[/cyan]"
                )

                MODULES[choice](
                    "http://127.0.0.1:8000"
                )

            elif choice == "09":

                console.print(
                    "[cyan]Using configured local WAF lab[/cyan]"
                )

                detect_waf(
                    "http://127.0.0.1:8080"
                )

            elif choice == "10":

                console.print(
                    "[cyan]Using configured local network lab[/cyan]"
                )

                analyze_network()

            elif choice == "11":

                console.print(
                    "[cyan]Using configured Full Reconnaissance lab[/cyan]"
                )

                full_recon()

            elif choice == "12":

                console.print(
                    "[cyan]Starting ReconX Report Generator[/cyan]"
                )

                console.print(
                    "[green]Output Formats: HTML, JSON, TXT[/green]"
                )

                generate_report()

            elif choice == "01":
                run_live_report()

            elif choice in ("14", "15"):
                MODULES[choice]()

            elif choice == "13":

                console.print(
                    "[cyan]Using configured Load Balancer lab[/cyan]"
                )

                analyze_load_balancer()

            else:

                target = Prompt.ask(
                    "[bold cyan]Enter authorized target URL[/bold cyan]"
                )

                try:

                    target = validate_target(target)

                except ValueError as error:

                    console.print(
                        f"Error: {error}",
                        style="bold red",
                        markup=False
                    )

                    input("\nPress Enter to continue...")
                    continue

                console.print(
                    "\n[green]Target validation successful![/green]"
                )

                console.print(
                    f"Validated Target: {target}",
                    style="green",
                    markup=False
                )

                console.print(
                    "[green]Scope Status: Authorized Local Lab[/green]"
                )

                MODULES[choice](target)

        except Exception as error:

            console.print(
                f"Module Error: {error}",
                style="bold red",
                markup=False
            )

        input("\nPress Enter to continue...")


if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        console.print(
            "\n[yellow]ReconX stopped.[/yellow]"
        )
