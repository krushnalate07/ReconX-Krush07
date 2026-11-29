
import requests
from rich.console import Console
from rich.table import Table
from urllib.parse import urlsplit
from utils.validator import validate_target
from utils.http_client import create_session

console = Console()

SECURITY_HEADERS = {
    "Content-Security-Policy": "XSS mitigation",
    "Strict-Transport-Security": "HTTPS enforcement",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME sniffing protection",
    "Referrer-Policy": "Referrer information control",
    "Permissions-Policy": "Browser feature restrictions"
}


def analyze_headers(target):

    console.print(
        "\n[bold cyan]Starting Security Headers Analysis...[/bold cyan]"
    )

    try:

        target = validate_target(target)

        with create_session(target) as session:

            with session.get(
                target,
                timeout=10,
                allow_redirects=False,
                stream=True
            ) as response:

                headers = response.headers.copy()
                status_code = response.status_code

    except (requests.RequestException, ValueError) as error:

        console.print(
            f"Connection Error: {error}",
            style="red",
            markup=False
        )
        return

    console.print(f"HTTP Status Code: {status_code}")

    protocol = urlsplit(target).scheme.upper()

    console.print(f"Protocol: {protocol}")

    table = Table(
        title="Security Headers Analysis",
        border_style="cyan"
    )

    table.add_column("Security Header", style="cyan")
    table.add_column("Status")
    table.add_column("Purpose")

    present = 0
    missing = 0
    not_applicable = 0

    for header, purpose in SECURITY_HEADERS.items():

        if (
            header == "Strict-Transport-Security"
            and protocol != "HTTPS"
        ):

            status = "[yellow]N/A (HTTP)[/yellow]"
            not_applicable += 1

        elif headers.get(header, "").strip():

            status = "[green]Present[/green]"
            present += 1

        else:

            status = "[red]Missing[/red]"
            missing += 1

        table.add_row(header, status, purpose)

    console.print(table)

    console.print("\n[bold cyan]Scan Summary[/bold cyan]")

    console.print(
        f"Total Headers Checked: {len(SECURITY_HEADERS)}"
    )

    console.print(
        f"[green]Present Headers: {present}[/green]"
    )

    console.print(
        f"[red]Missing Headers: {missing}[/red]"
    )

    console.print(
        f"[yellow]Not Applicable: {not_applicable}[/yellow]"
    )

    console.print(
        "\n[yellow]Missing headers are potential weaknesses, "
        "not confirmed vulnerabilities.[/yellow]"
    )

    console.print(
        "[yellow]Header presence does not guarantee "
        "secure configuration.[/yellow]"
    )
