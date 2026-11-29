
import time

import dns.message
import dns.query
import dns.flags
import dns.rcode
import dns.reversename
import dns.exception

from rich.console import Console
from rich.table import Table
from rich.text import Text

from utils.validator import validate_target

console = Console()

DNS_SERVER = "127.0.0.1"
DNS_PORT = 5353
LAB_DOMAIN = "reconx.test."


def analyze_dns(target):

    try:
        target = validate_target(target)

    except ValueError as error:
        console.print(
            str(error),
            style="red",
            markup=False
        )
        return

    console.print(
        "\n[bold cyan]Starting Live DNS Enumeration...[/bold cyan]"
    )

    console.print(
        "[green]Mode: Live Local DNS Lab[/green]"
    )

    console.print(f"DNS Server: {DNS_SERVER}")
    console.print(f"DNS Port: {DNS_PORT}")
    console.print(f"Lab Domain: {LAB_DOMAIN}")

    queries = [
        (LAB_DOMAIN, "A"),
        (LAB_DOMAIN, "AAAA"),
        (LAB_DOMAIN, "MX"),
        (LAB_DOMAIN, "NS"),
        (LAB_DOMAIN, "TXT"),
        (LAB_DOMAIN, "SOA"),
        ("www.reconx.test.", "CNAME"),
        (
            dns.reversename.from_address(
                "127.0.0.1"
            ).to_text(),
            "PTR"
        )
    ]

    table = Table(
        title="Live DNS Enumeration Results",
        border_style="cyan"
    )

    table.add_column("Type", style="cyan")
    table.add_column("Record Value")
    table.add_column("TTL")
    table.add_column("Time")
    table.add_column("Status")

    successful = 0
    failed = 0
    total_records = 0

    for name, record_type in queries:

        try:

            start = time.perf_counter()

            query = dns.message.make_query(
                name,
                record_type
            )

            query.flags &= ~dns.flags.RD

            response = dns.query.udp(
                query,
                DNS_SERVER,
                port=DNS_PORT,
                timeout=3
            )

            elapsed = (
                time.perf_counter() - start
            ) * 1000

            if response.rcode() != dns.rcode.NOERROR:

                table.add_row(
                    record_type,
                    dns.rcode.to_text(response.rcode()),
                    "-",
                    f"{elapsed:.2f} ms",
                    "[red]Failed[/red]"
                )

                failed += 1
                continue

            if not response.answer:

                table.add_row(
                    record_type,
                    "No records found",
                    "-",
                    f"{elapsed:.2f} ms",
                    "[yellow]Empty[/yellow]"
                )

                failed += 1
                continue

            for answer in response.answer:

                for record in answer:

                    table.add_row(
                        record_type,
                        Text(record.to_text()),
                        str(answer.ttl),
                        f"{elapsed:.2f} ms",
                        "[green]Found[/green]"
                    )

                    total_records += 1

            successful += 1

        except (dns.exception.DNSException, OSError) as error:

            table.add_row(
                record_type,
                Text(str(error)),
                "-",
                "-",
                "[red]Error[/red]"
            )

            failed += 1

    console.print(table)

    console.print(
        "\n[bold cyan]DNS Scan Summary[/bold cyan]"
    )

    console.print(f"Total Queries: {len(queries)}")

    console.print(
        f"[green]Successful Queries: {successful}[/green]"
    )

    console.print(
        f"[red]Failed Queries: {failed}[/red]"
    )

    console.print(
        f"Total Records Found: {total_records}"
    )

    console.print(
        "\n[green]DNS enumeration finished.[/green]"
    )

    console.print(
        "[yellow]Results obtained from the "
        "configured local DNS lab server.[/yellow]"
    )
