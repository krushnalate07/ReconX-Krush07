
import requests

from rich.console import Console
from rich.table import Table

from utils.validator import validate_target
from utils.http_client import create_session


console = Console()

LAB_URL = "http://127.0.0.1:8080"


def detect_waf(target):

    try:

        target = validate_target(target)

    except ValueError as error:

        console.print(
            f"Target Validation Error: {error}",
            style="red",
            markup=False
        )

        return

    if target != LAB_URL:

        console.print(
            "[red]Only the configured WAF lab is supported.[/red]"
        )

        return

    console.print(
        "\n[bold cyan]Starting WAF Lab Detection...[/bold cyan]"
    )

    console.print(
        "[green]Mode: Authorized Local Lab[/green]"
    )

    console.print(
        "[green]HTTP Client: SecureSession[/green]"
    )

    console.print(
        f"Target: {target}",
        markup=False
    )

    try:

        with create_session(target) as session:

            response = session.get(
                target,
                timeout=5
            )

        headers = response.headers

        waf_marker = headers.get(
            "X-ReconX-Lab-WAF", "Not Found"
        )

        lab_mode = headers.get(
            "X-ReconX-Lab-Mode", "Not Found"
        )

        detected = (
            response.status_code == 200
            and waf_marker == "Enabled"
            and lab_mode == "Simulation"
        )

        table = Table(
            title="WAF Detection Results",
            border_style="cyan"
        )

        table.add_column("Property", style="cyan")
        table.add_column("Result")

        table.add_row("Target", target)

        table.add_row(
            "HTTP Status",
            str(response.status_code)
        )

        table.add_row(
            "Detection Method",
            "HTTP Header Analysis"
        )

        table.add_row(
            "WAF Lab Marker",
            waf_marker
        )

        table.add_row(
            "Environment",
            lab_mode
        )

        table.add_row(
            "HTTP Client",
            "SecureSession"
        )

        if detected:

            table.add_row(
                "Detection Status",
                "[green]Simulated WAF Detected[/green]"
            )

        else:

            table.add_row(
                "Detection Status",
                "[yellow]Lab Marker Not Detected[/yellow]"
            )

        console.print(table)

        console.print(
            "\n[bold cyan]WAF Scan Summary[/bold cyan]"
        )

        console.print(
            "Detection Method: Header Inspection"
        )

        console.print(
            "Requests Sent: 1"
        )

        console.print(
            "Attack Payloads Sent: 0"
        )

        console.print(
            "[green]WAF lab analysis completed.[/green]"
        )

        console.print(
            "[yellow]Simulation only. "
            "Actual firewall protection is not verified.[/yellow]"
        )

    except (requests.RequestException, ValueError) as error:

        console.print(
            f"Connection Error: {error}",
            style="red",
            markup=False
        )


if __name__ == "__main__":

    detect_waf(LAB_URL)
