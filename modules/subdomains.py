
import dns.message
import dns.query
import dns.flags
import dns.rcode
import dns.exception
import dns.rdatatype

from rich.console import Console
from rich.table import Table

from utils.validator import validate_target

console = Console()

DNS_SERVER = "127.0.0.1"
DNS_PORT = 5353
LAB_DOMAIN = "reconx.test."

LAB_NAMES = (
    "www",
    "api",
    "dev",
    "admin",
    "mail",
    "ns1",
    "staging",
    "blog",
    "portal",
    "missing-test"
)


def discover_subdomains(target):

    try:
        validate_target(target)

    except ValueError as error:
        console.print(str(error), style="red", markup=False)
        return

    console.print(
        "\n[bold cyan]Starting Subdomain Discovery...[/bold cyan]"
    )

    console.print("[green]Mode: Authorized Local DNS Lab[/green]")
    console.print(f"Domain: {LAB_DOMAIN}")
    console.print(f"DNS Server: {DNS_SERVER}:{DNS_PORT}")

    table = Table(
        title="Subdomain Discovery Results",
        border_style="cyan"
    )

    table.add_column("Subdomain", style="cyan")
    table.add_column("Type")
    table.add_column("Record Value")
    table.add_column("Status")

    found = 0
    missing = 0
    errors = 0

    for label in LAB_NAMES:

        name = f"{label}.{LAB_DOMAIN}"
        records = []
        failed = False

        for record_type in ("A", "AAAA", "CNAME"):

            try:
                query = dns.message.make_query(
                    name, record_type
                )

                query.flags &= ~dns.flags.RD

                response = dns.query.udp(
                    query,
                    DNS_SERVER,
                    port=DNS_PORT,
                    timeout=2
                )

                if response.rcode() == dns.rcode.NXDOMAIN:
                    break

                if response.rcode() != dns.rcode.NOERROR:
                    failed = True
                    continue

                for answer in response.answer:

                    for record in answer:

                        records.append((
                            dns.rdatatype.to_text(answer.rdtype),
                            record.to_text()
                        ))

            except (dns.exception.DNSException, OSError):
                failed = True

        if records:

            found += 1

            for record_type, value in records:

                table.add_row(
                    name,
                    record_type,
                    value,
                    "[green]Found[/green]"
                )

        elif failed:

            errors += 1

            table.add_row(
                name, "-", "-",
                "[red]Query Error[/red]"
            )

        else:

            missing += 1

            table.add_row(
                name, "-", "-",
                "[yellow]Not Found[/yellow]"
            )

    console.print(table)

    console.print(
        "\n[bold cyan]Subdomain Discovery Summary[/bold cyan]"
    )

    console.print(f"Candidates Checked: {len(LAB_NAMES)}")
    console.print(f"[green]Subdomains Found: {found}[/green]")
    console.print(f"[yellow]Not Found: {missing}[/yellow]")
    console.print(f"[red]Query Errors: {errors}[/red]")

    console.print(
        "\n[green]Subdomain discovery completed.[/green]"
    )

    console.print(
        "[yellow]Results are limited to configured "
        "local lab candidates.[/yellow]"
    )
