import requests

from urllib.parse import urlsplit
from rich.console import Console
from rich.table import Table
from rich.text import Text

from modules.live_dns import analyze_live_dns
from modules.live_tls import analyze_live_tls
from modules.live_headers import HEADERS
from modules.live_technology import extract_metadata

from utils.live_console import console


def analyze_http(target):
    try:
        with requests.Session() as session:
            session.trust_env = False

            with session.get(
                target,
                timeout=10,
                verify=True,
                allow_redirects=False,
                stream=True
            ) as response:

                status = response.status_code
                headers = response.headers.copy()

                console.print(f"HTTP Status: {status}")

                if not 200 <= status < 300:
                    console.print(
                        "Normal page unavailable. "
                        "Page assessment skipped.",
                        style="yellow"
                    )
                    return {
                        "status": "partial",
                        "http_status": status,
                        "page_assessed": False
                    }

                html = response.raw.read(
                    1024 * 1024,
                    decode_content=True
                )

        table = Table(title="Security Headers")
        table.add_column("Header")
        table.add_column("Status")
        table.add_column("Actual Value")

        findings = []
        present = 0
        missing = 0
        empty = 0

        for name in HEADERS:
            value = headers.get(name)

            if value is None:
                state = "Missing"
                missing += 1
            elif not value.strip():
                state = "Empty"
                empty += 1
            else:
                state = "Present"
                present += 1

            findings.append({
                "header": name,
                "status": state.lower(),
                "value": value
            })

            table.add_row(
                name,
                state,
                Text(value if value is not None else "Not returned")
            )

        console.print(table)
        console.print(f"Present: {present}")
        console.print(f"Missing: {missing}")
        console.print(f"Empty: {empty}")

        console.print(
            "Missing headers are not confirmed vulnerabilities."
        )

        metadata = extract_metadata(headers, html)

        table = Table(title="Technology Metadata")
        table.add_column("Property")
        table.add_column("Observed Value")

        for name, value in metadata.items():
            table.add_row(name, Text(str(value)))

        console.print(table)

        infrastructure = Table(
            title="Infrastructure Observations"
        )
        infrastructure.add_column("Property")
        infrastructure.add_column("Result")

        infrastructure.add_row(
            "WAF Protection",
            "Unknown - not independently tested"
        )

        infrastructure.add_row(
            "Load Balancer",
            "Unknown - topology not verified"
        )

        infrastructure.add_row(
            "Backend Count",
            "Not determined"
        )

        infrastructure.add_row(
            "Distribution Algorithm",
            "Not determined"
        )

        infrastructure.add_row(
            "Server Metadata",
            Text(headers.get("Server", "Not disclosed"))
        )

        infrastructure.add_row(
            "Cache Metadata",
            Text(headers.get("Cache-Control", "Not disclosed"))
        )


        evidence = {}

        for name in (
            "Server",
            "Via",
            "Cache-Control",
            "Age",
            "Content-Type",
            "Content-Encoding",
            "Vary"
        ):
            value = headers.get(name)

            if value and value.strip():
                evidence[name] = value.strip()

        infrastructure.add_row(
            "Proxy Metadata",
            Text(evidence.get("Via", "Not disclosed"))
        )

        infrastructure.add_row(
            "Cache Age",
            Text(evidence.get("Age", "Not disclosed"))
        )

        infrastructure.add_row(
            "Content Encoding",
            Text(evidence.get(
                "Content-Encoding", "Not disclosed"
            ))
        )

        infrastructure.add_row(
            "Response Variation",
            Text(evidence.get("Vary", "Not disclosed"))
        )

        console.print(infrastructure)
        console.print(
            "Multiple DNS addresses do not prove "
            "load balancing or backend count."
        )

        console.print("HTTP Requests: 1")
        console.print("Metadata identities are not independently verified.")

        return {
            "status": "success",
            "http_status": status,
            "page_assessed": True,
            "security_headers": findings,
            "header_counts": {
                "present": present,
                "missing": missing,
                "empty": empty
            },
            "technology": metadata,
            "infrastructure": {
                "waf": "unknown",
                "load_balancer": "unknown",
                "backend_count": None,
                "algorithm": None,
                "server": headers.get("Server"),
                "cache_control": headers.get("Cache-Control"),
                "response_evidence": evidence
            }
        }

    except Exception as error:
        console.print(
            Text(f"HTTP Analysis Failed: {error}"),
            style="red"
        )


        return {
            "status": "failed",
            "error": str(error)
        }


def live_recon(target):
    target = target.strip()

    try:
        parsed = urlsplit(target)

        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in (None, 443)
        ):
            raise ValueError(
                "Valid HTTPS URL on port 443 required."
            )

    except ValueError as error:
        console.print(Text(str(error)), style="red")
        return

    console.rule("ReconX Live Reconnaissance")
    console.print(Text(f"Target: {target}"))

    console.rule("01 - DNS & IP Discovery")
    dns_data = analyze_live_dns(target)

    console.rule("02 - SSL/TLS Assessment")
    tls_data = analyze_live_tls(target)

    console.rule("03 - HTTP & Security Headers")
    http_data = analyze_http(target)

    console.rule("Reconnaissance Finished")
    console.print(
        "Review individual results for failures and limitations."
    )


    modules = {
        "dns": dns_data or {"status": "failed"},
        "tls": tls_data or {"status": "failed"},
        "http": http_data or {"status": "failed"}
    }

    states = [item["status"] for item in modules.values()]

    overall = (
        "success" if all(s == "success" for s in states)
        else "failed" if all(s == "failed" for s in states)
        else "partial"
    )

    console.print(f"Assessment Status: {overall}")

    return {
        "status": overall,
        "modules": modules
    }


if __name__ == "__main__":
    target = input("Enter authorized HTTPS URL: ")

    if input("Authorized to assess this target? [y/N]: ").strip().lower() == "y":
        live_recon(target)
    else:
        console.print("Assessment cancelled.")
