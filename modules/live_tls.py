import hashlib
import ssl
import socket

from datetime import datetime, timezone
from urllib.parse import urlsplit
from rich.console import Console
from rich.table import Table
from rich.text import Text

from utils.live_console import console


def analyze_live_tls(target):
    try:
        parsed = urlsplit(target.strip())

        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("Enter a valid HTTPS URL.")

        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL credentials are not allowed.")

        hostname = parsed.hostname
        port = parsed.port if parsed.port is not None else 443

        if port != 443:
            raise ValueError("Only standard HTTPS port 443 is supported.")

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, port), timeout=10
        ) as sock:
            with context.wrap_socket(
                sock, server_hostname=hostname
            ) as tls:
                peer = tls.getpeername()
                cert = tls.getpeercert()
                certificate_der = tls.getpeercert(binary_form=True)
                version = tls.version()
                cipher = tls.cipher()

        subject = ", ".join(
            f"{k}={v}"
            for group in cert.get("subject", ())
            for k, v in group
        )

        issuer = ", ".join(
            f"{k}={v}"
            for group in cert.get("issuer", ())
            for k, v in group
        )

        expiry = datetime.fromtimestamp(
            ssl.cert_time_to_seconds(cert["notAfter"]),
            tz=timezone.utc
        )

        days = (expiry - datetime.now(timezone.utc)).days

        results = [
            ("Hostname", hostname),
            ("Port", port),
            ("Connected IP", peer[0]),
            ("TCP Connectivity", "Established"),
            ("Certificate Verification", "Passed"),
            ("TLS Version", version),
            ("Cipher Suite", cipher[0]),
            ("Cipher Bits", cipher[2]),
            ("Certificate Subject", subject),
            ("Certificate Issuer", issuer),
            ("Valid From", cert.get("notBefore")),
            ("Valid Until", cert.get("notAfter")),
            ("Days Remaining", days),
        ]


        dns_names = sorted({
            value.lower()
            for kind, value in cert.get("subjectAltName", ())
            if kind == "DNS"
        })


        hostname_normalized = hostname.lower().rstrip(".")

        scoped_names = sorted({
            name for name in dns_names
            if not name.startswith("*.")
            and (
                name == hostname_normalized
                or name.endswith("." + hostname_normalized)
            )
        })

        wildcard_names = sorted({
            name for name in dns_names
            if name.startswith("*.")
        })

        other_names = sorted(
            set(dns_names)
            - set(scoped_names)
            - set(wildcard_names)
        )

        results.extend([
            ("In-scope Certificate Names",
             ", ".join(scoped_names) or "None observed"),
            ("Wildcard Certificate Names",
             ", ".join(wildcard_names) or "None observed"),
            ("Other Certificate Names",
             ", ".join(other_names) or "None observed"),
            ("Active Subdomains",
             "Not independently verified")
        ])

        results.extend([
            (
                "Certificate DNS Names",
                ", ".join(dns_names) or "Not disclosed"
            ),
            (
                "Certificate SHA-256",
                hashlib.sha256(certificate_der).hexdigest()
            ),
            (
                "Certificate Serial Number",
                cert.get("serialNumber", "Not disclosed")
            )
        ])

        table = Table(title="Live SSL/TLS Assessment")
        table.add_column("Property", style="cyan")
        table.add_column("Actual Result")

        for name, value in results:
            table.add_row(name, Text(str(value)))

        console.print(table)

        console.print(
            "Only the negotiated TLS connection "
            "was assessed.",
            style="yellow"
        )

        return {
            "status": "success",
            "network_evidence": {
                "connected_ip": peer[0],
                "port": peer[1],
                "protocol": "TCP",
                "connectivity": "established",
                "tls_verified": True,
                "additional_connections": 0
            },
            "properties": dict(results),
            "certificate_dns_names": dns_names,
            "scoped_certificate_names": scoped_names,
            "wildcard_names": wildcard_names,
            "other_certificate_names": other_names,
            "active_subdomains_verified": False
        }

    except (OSError, ValueError, KeyError) as error:
        console.print(
            Text(f"TLS Assessment Failed: {error}"),
            style="red"
        )


        return {
            "status": "failed",
            "error": str(error),
            "error_type": (
                "certificate_verification"
                if isinstance(error, ssl.SSLCertVerificationError)
                else "connection_or_analysis_error"
            ),
            "verification_code": getattr(
                error, "verify_code", None
            ),
            "verification_message": getattr(
                error, "verify_message", None
            )
        }


if __name__ == "__main__":
    target = input("Enter authorized HTTPS URL: ")

    if input("Authorized to assess this target? [y/N]: ").strip().lower() == "y":
        analyze_live_tls(target)
    else:
        console.print("Assessment cancelled.")
