from urllib.parse import urlsplit
from utils.live_console import console
from rich.table import Table
from rich.text import Text


def analyze_subdomains(target, tls_data):
    hostname = urlsplit(target).hostname.lower().rstrip(".")

    names = sorted({
        name.strip().lower().rstrip(".")
        for name in tls_data.get("certificate_dns_names", [])
        if isinstance(name, str) and name.strip()
    })

    candidates = [
        name for name in names
        if not name.startswith("*.")
        and name.endswith("." + hostname)
    ]

    wildcards = [
        name for name in names
        if name.startswith("*.")
    ]

    table = Table(title="Certificate Subdomain Evidence")
    table.add_column("Property")
    table.add_column("Result")

    table.add_row("Target Scope", Text(hostname))
    table.add_row("Unique Certificate Names", str(len(names)))
    table.add_row("In-scope Candidates", str(len(candidates)))
    table.add_row("Wildcard Names", str(len(wildcards)))

    for name in candidates:
        table.add_row("Candidate", Text(name))

    table.add_row("DNS Verification", "Separate verification stage")
    console.print(table)

    return {
        "status": (
            "success" if tls_data.get("status") == "success"
            else "unavailable"
        ),
        "source": "TLS certificate SAN",
        "scope": hostname,
        "candidates": candidates,
        "candidate_count": len(candidates),
        "wildcards": wildcards,
        "dns_verified": False,
        "complete_discovery": False
    }
