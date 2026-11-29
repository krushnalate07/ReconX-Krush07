import dns.resolver
import dns.exception

from urllib.parse import urlsplit
from rich.console import Console
from rich.table import Table
from rich.text import Text

from utils.live_console import console

RECORD_TYPES = (
    "A", "AAAA", "MX", "NS",
    "TXT", "CNAME", "SOA", "CAA"
)


def analyze_live_dns(target):
    target = target.strip()

    if "://" not in target:
        target = "https://" + target

    parsed = urlsplit(target)
    hostname = parsed.hostname

    if (
        parsed.scheme not in ("http", "https")
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        console.print("Invalid target URL.")
        return

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    table = Table(title="Public DNS Records")
    table.add_column("Type")
    table.add_column("Record Value")
    table.add_column("TTL")
    table.add_column("Status")

    found = set()
    records = []
    queries = {}

    for record_type in RECORD_TYPES:
        try:
            answer = resolver.resolve(
                hostname,
                record_type,
                search=False
            )

            for record in answer:
                value = record.to_text()
                key = (record_type, value)

                if key in found:
                    continue

                found.add(key)
                queries[record_type] = "found"
                records.append({
                    "type": record_type,
                    "value": value,
                    "ttl": answer.rrset.ttl,
                    "record_owner": str(answer.rrset.name)
                })

                table.add_row(
                    record_type,
                    Text(value),
                    str(answer.rrset.ttl),
                    "[green]Found[/green]"
                )

        except dns.resolver.NoAnswer:
            queries[record_type] = "no_record"
            table.add_row(
                record_type, "-", "-",
                "[yellow]No record[/yellow]"
            )

        except dns.resolver.NXDOMAIN:
            queries[record_type] = "nxdomain"
            console.print("Domain does not exist.")
            break

        except (dns.exception.DNSException, OSError) as error:
            queries[record_type] = "failed"
            table.add_row(
                record_type,
                Text(str(error)),
                "-",
                "[red]Query failed[/red]"
            )

    console.print(Text(f"\nHostname: {hostname}"))
    console.print(table)

    addresses = sorted({
        value for kind, value in found
        if kind in ("A", "AAAA")
    })

    console.print("\nResolved IP Addresses:")

    for address in addresses:
        console.print(Text(address))

    console.print(f"Unique IP Addresses: {len(addresses)}")
    console.print(f"Unique DNS Records: {len(found)}")

    console.print(
        "DNS addresses may belong to a CDN "
        "or reverse proxy, not the origin server."
    )


    for kind in RECORD_TYPES:
        queries.setdefault(kind, "not_checked")

    complete = all(
        state in ("found", "no_record")
        for state in queries.values()
    )

    return {
        "status": "success" if complete else (
            "partial" if records else "failed"
        ),
        "hostname": hostname,
        "records": sorted(
            records,
            key=lambda r: (r["type"], r["value"])
        ),
        "addresses": addresses,
        "query_status": queries,
        "unique_records": len(records)
    }


if __name__ == "__main__":
    analyze_live_dns(input("Enter domain or URL: "))
