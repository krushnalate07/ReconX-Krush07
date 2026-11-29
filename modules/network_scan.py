
import socket
import time
import errno

from rich.console import Console
from rich.table import Table

console = Console()

LAB_HOST = "127.0.0.1"

LAB_PORTS = {
    8000: "HTTP Lab",
    8443: "HTTPS Lab",
    8080: "WAF Lab",
    8081: "Load Balancer Lab",
    9999: "Negative Control"
}


def analyze_network():

    console.print(
        "\n[bold cyan]Starting Network & Port Analysis...[/bold cyan]"
    )

    console.print("Mode: Authorized Local Lab")
    console.print(f"Target Host: {LAB_HOST}")
    console.print("Scan Method: TCP Connect")

    table = Table(
        title="Network & Port Analysis Results",
        border_style="cyan"
    )

    table.add_column("Port", style="cyan")
    table.add_column("Protocol")
    table.add_column("Expected Service")
    table.add_column("Status")
    table.add_column("Response Time")

    open_ports = 0
    closed_ports = 0
    unknown_ports = 0

    for port, service in LAB_PORTS.items():

        start = time.perf_counter()

        try:

            with socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            ) as sock:

                sock.settimeout(1)

                result = sock.connect_ex(
                    (LAB_HOST, port)
                )

            if result == 0:

                status = "[green]Open[/green]"
                open_ports += 1

            elif result == errno.ECONNREFUSED:

                status = "[red]Closed[/red]"
                closed_ports += 1

            else:

                status = "[yellow]Unknown[/yellow]"
                unknown_ports += 1

        except OSError:

            status = "[yellow]Error[/yellow]"
            unknown_ports += 1

        elapsed = (
            time.perf_counter() - start
        ) * 1000

        table.add_row(
            str(port),
            "TCP",
            service,
            status,
            f"{elapsed:.2f} ms"
        )

    console.print(table)

    console.print(
        "\n[bold cyan]Network Scan Summary[/bold cyan]"
    )

    console.print(
        f"Total Ports Checked: {len(LAB_PORTS)}"
    )

    console.print(
        f"[green]Open Ports: {open_ports}[/green]"
    )

    console.print(
        f"[red]Closed Ports: {closed_ports}[/red]"
    )

    console.print(
        f"[yellow]Unknown Ports: {unknown_ports}[/yellow]"
    )

    console.print(
        "\n[green]Network analysis completed.[/green]"
    )

    console.print(
        "[yellow]Service labels are configured lab names, "
        "not verified service fingerprints.[/yellow]"
    )


if __name__ == "__main__":

    analyze_network()
