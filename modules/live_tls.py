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
                cert = tls.getpeercert()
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

    except (OSError, ValueError, KeyError) as error:
        console.print(
            Text(f"TLS Assessment Failed: {error}"),
            style="red"
        )


if __name__ == "__main__":
    target = input("Enter authorized HTTPS URL: ")

    if input("Authorized to assess this target? [y/N]: ").strip().lower() == "y":
        analyze_live_tls(target)
    else:
        console.print("Assessment cancelled.")
