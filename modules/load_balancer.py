
import requests

from collections import Counter
from rich.console import Console
from rich.table import Table

from utils.validator import validate_target
from utils.http_client import create_session


console = Console()

LAB_URL = "http://127.0.0.1:8081"


def analyze_load_balancer():

    try:

        target = validate_target(LAB_URL)

    except ValueError as error:

        console.print(
            f"Target Validation Error: {error}",
            style="red",
            markup=False
        )

        return

    console.print(
        "\n[bold cyan]Starting Load Balancer Analysis...[/bold cyan]"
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

    backends = []

    table = Table(
        title="Load Balancer Analysis Results",
        border_style="cyan"
    )

    table.add_column("Request", style="cyan")
    table.add_column("HTTP Status")
    table.add_column("Backend")
    table.add_column("Algorithm")

    try:

        with create_session(target) as session:

            for number in range(1, 7):

                response = session.get(
                    target,
                    timeout=5
                )

                backend = response.headers.get(
                    "X-ReconX-Lab-Backend",
                    "Unknown"
                )

                algorithm = response.headers.get(
                    "X-ReconX-Lab-Algorithm",
                    "Unknown"
                )

                mode = response.headers.get(
                    "X-ReconX-Lab-Mode"
                )

                if (
                    response.status_code != 200
                    or mode != "Simulation"
                    or backend == "Unknown"
                ):

                    console.print(
                        "[red]Invalid lab response.[/red]"
                    )

                    return

                backends.append(backend)

                table.add_row(
                    str(number),
                    str(response.status_code),
                    backend,
                    algorithm
                )

        console.print(table)

        distribution = Counter(backends)

        summary = Table(
            title="Backend Distribution",
            border_style="cyan"
        )

        summary.add_column("Backend")
        summary.add_column("Requests")
        summary.add_column("Distribution")

        for backend, count in distribution.items():

            percentage = count / len(backends) * 100

            summary.add_row(
                backend,
                str(count),
                f"{percentage:.2f}%"
            )

        console.print(summary)

        round_robin = (
            len(distribution) == 3
            and len(set(backends[:3])) == 3
            and backends[:3] == backends[3:]
        )

        console.print(
            "\n[bold cyan]Load Balancer Summary[/bold cyan]"
        )

        console.print(
            f"Total Requests: {len(backends)}"
        )

        console.print(
            f"Unique Backends: {len(distribution)}"
        )

        console.print(
            "HTTP Client: SecureSession"
        )

        console.print(
            "Attack Payloads Sent: 0"
        )

        if round_robin:

            console.print(
                "[green]Round Robin Pattern: Observed[/green]"
            )

        else:

            console.print(
                "[yellow]Round Robin Pattern: Not Confirmed[/yellow]"
            )

        console.print(
            "[green]Load balancer analysis completed.[/green]"
        )

        console.print(
            "[yellow]Simulated backend identities only. "
            "Actual traffic forwarding is not verified.[/yellow]"
        )

    except (requests.RequestException, ValueError) as error:

        console.print(
            f"Connection Error: {error}",
            style="red",
            markup=False
        )


if __name__ == "__main__":

    analyze_load_balancer()
