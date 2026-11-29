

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
    "01": passive_recon,
    "02": analyze_active,
    "03": analyze_dns,
    "04": discover_subdomains,
    "05": detect_technology,
    "06": analyze_headers,
    "07": analyze_ssl,
    "08": detect_waf,
    "09": analyze_network,
    "10": full_recon,
    "11": generate_report,
    "12": analyze_load_balancer,
    "13": run_live_report
}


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
        ("01", "Passive Reconnaissance"),
        ("02", "Active Reconnaissance"),
        ("03", "DNS Enumeration"),
        ("04", "Subdomain Discovery"),
        ("05", "Technology Fingerprinting"),
        ("06", "Security Headers Analysis"),
        ("07", "SSL/TLS Assessment"),
        ("08", "WAF Detection"),
        ("09", "Network & Port Analysis"),
        ("10", "Full Reconnaissance"),
        ("11", "Generate Report"),
        ("12", "Load Balancer Analysis"),
        ("13", "Live Reconnaissance & Reports"),
        ("00", "Exit")
    ]

    for number, name in options:

        if number == "01":
            status = "[green]Offline OSINT[/green]"

        elif number in ("02", "03", "04", "09"):
            status = "[green]Live Lab[/green]"

        elif number == "10":
            status = "[green]Full Lab[/green]"

        elif number == "11":
            status = "[green]Available[/green]"

        elif number in ("08", "12"):
            status = "[green]Lab Mode[/green]"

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
            choices=[f"{i:02d}" for i in range(14)]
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

            if choice == "01":

                console.print(
                    "[cyan]Using offline OSINT sample datasets[/cyan]"
                )

                passive_recon()

            elif choice in ("03", "04"):

                console.print(
                    "[cyan]Using configured local DNS lab[/cyan]"
                )

                MODULES[choice](
                    "http://127.0.0.1:8000"
                )

            elif choice == "08":

                console.print(
                    "[cyan]Using configured local WAF lab[/cyan]"
                )

                detect_waf(
                    "http://127.0.0.1:8080"
                )

            elif choice == "09":

                console.print(
                    "[cyan]Using configured local network lab[/cyan]"
                )

                analyze_network()

            elif choice == "10":

                console.print(
                    "[cyan]Using configured Full Reconnaissance lab[/cyan]"
                )

                full_recon()

            elif choice == "11":

                console.print(
                    "[cyan]Starting ReconX Report Generator[/cyan]"
                )

                console.print(
                    "[green]Output Formats: HTML, JSON, TXT[/green]"
                )

                generate_report()

            elif choice == "13":
                run_live_report()

            elif choice == "12":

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
