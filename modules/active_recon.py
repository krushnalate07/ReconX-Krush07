
import time
import subprocess
from urllib.parse import urlsplit

import requests
from rich.console import Console
from rich.table import Table

from utils.validator import validate_target
from utils.http_client import create_session

console = Console()


def analyze_active(target):

    target = validate_target(target)
    parsed = urlsplit(target)

    if parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("Only local lab targets are supported.")

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Unsupported protocol.")

    console.print(
        "\n[bold cyan]Starting Active Reconnaissance...[/bold cyan]"
    )

    console.print("[green]Mode: Authorized Local Lab[/green]")

    console.print(
        "[green]HTTP Client: SecureSession[/green]"
    )

    console.print(f"Target: {target}", markup=False)

    table = Table(
        title="Active Reconnaissance Results",
        border_style="cyan"
    )

    table.add_column("Property", style="cyan")
    table.add_column("Result")

    table.add_row("Hostname", parsed.hostname)
    table.add_row("Protocol", parsed.scheme.upper())

    table.add_row(
        "Port",
        str(parsed.port or (
            443 if parsed.scheme == "https" else 80
        ))
    )

    successful = 0
    failed = 0

    with create_session(target) as session:

        for method in ("GET", "HEAD", "OPTIONS"):

            try:

                start = time.perf_counter()

                response = session.request(
                    method,
                    target,
                    timeout=5
                )

                elapsed = (
                    time.perf_counter() - start
                ) * 1000

                successful += 1

                table.add_row(
                    f"{method} Status",
                    str(response.status_code)
                )

                table.add_row(
                    f"{method} Response Time",
                    f"{elapsed:.2f} ms"
                )

                if method == "GET":

                    table.add_row(
                        "Web Server",
                        response.headers.get(
                            "Server", "Not disclosed"
                        )
                    )

                    table.add_row(
                        "Content Type",
                        response.headers.get(
                            "Content-Type", "Not disclosed"
                        )
                    )

                    table.add_row(
                        "Response Size",
                        f"{len(response.content)} bytes"
                    )

                    table.add_row(
                        "Redirect",
                        response.headers.get(
                            "Location", "None"
                        )
                    )

                if method == "OPTIONS":

                    table.add_row(
                        "Advertised HTTP Methods",
                        response.headers.get(
                            "Allow", "Not disclosed"
                        )
                    )

            except (requests.RequestException, ValueError) as error:

                failed += 1

                table.add_row(
                    f"{method} Connection",
                    "[red]Failed[/red]"
                )

                console.print(
                    str(error),
                    style="red",
                    markup=False
                )

    try:

        ping = subprocess.run(
            [
                "ping", "-c", "1", "-W", "2",
                parsed.hostname
            ],
            capture_output=True,
            text=True,
            timeout=5
        )

        table.add_row(
            "Ping Connectivity",
            "Reachable" if ping.returncode == 0
            else "No reply"
        )

    except (OSError, subprocess.TimeoutExpired):

        table.add_row(
            "Ping Connectivity",
            "Unavailable"
        )

    console.print(table)

    console.print(
        "\n[bold cyan]Active Reconnaissance Summary[/bold cyan]"
    )

    console.print("HTTP Requests Attempted: 3")

    console.print(
        f"Successful Connections: [green]{successful}[/green]"
    )

    console.print(
        f"Failed Connections: [red]{failed}[/red]"
    )

    console.print("Attack Payloads Sent: 0")

    console.print(
        "\n[green]Active reconnaissance finished.[/green]"
    )

    console.print(
        "[yellow]HTTP method responses do not confirm "
        "vulnerabilities.[/yellow]"
    )


if __name__ == "__main__":

    analyze_active("http://127.0.0.1:8000")
