
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlsplit

from rich.console import Console
from rich.table import Table
from rich.text import Text

from utils.validator import validate_target
from utils.http_client import certificate_path

console = Console()


def analyze_ssl(target):

    console.print(
        "\n[bold cyan]Starting SSL/TLS Assessment...[/bold cyan]"
    )

    try:

        target = validate_target(target)
        parsed = urlsplit(target)

        if parsed.scheme != "https":

            console.print(
                "[yellow]Please enter an HTTPS URL.[/yellow]"
            )
            return

        hostname = parsed.hostname
        port = parsed.port or 443

        cert_path = certificate_path(target)

        context = ssl.create_default_context(
            cafile=None if cert_path is True else cert_path
        )

        with socket.create_connection(
            (hostname, port),
            timeout=10
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as tls:

                certificate = tls.getpeercert()
                tls_version = tls.version()
                cipher = tls.cipher()

        subject = ", ".join(
            f"{key}={value}"
            for group in certificate.get("subject", ())
            for key, value in group
        )

        issuer = ", ".join(
            f"{key}={value}"
            for group in certificate.get("issuer", ())
            for key, value in group
        )

        expiry = certificate.get("notAfter", "Unknown")

        expiry_timestamp = ssl.cert_time_to_seconds(expiry)

        expiry_date = datetime.fromtimestamp(
            expiry_timestamp,
            tz=timezone.utc
        )

        remaining_days = (
            expiry_date - datetime.now(timezone.utc)
        ).days

        table = Table(
            title="SSL/TLS Assessment Results",
            border_style="cyan"
        )

        table.add_column("Property", style="cyan")
        table.add_column("Result")

        results = [
            ("Hostname", hostname),
            ("Port", port),
            ("HTTPS Connection", "Successful"),
            ("Certificate Verification", "Passed"),
            ("TLS Version", tls_version),
            ("Cipher Suite", cipher[0]),
            ("Cipher Bits", cipher[2]),
            ("Certificate Subject", subject),
            ("Certificate Issuer", issuer),
            ("Valid From", certificate.get("notBefore")),
            ("Valid Until", expiry),
            ("Days Remaining", remaining_days),
            (
                "Trust Source",
                "Local Lab Certificate"
                if cert_path is not True
                else "Default CA Store"
            )
        ]

        for name, value in results:

            table.add_row(name, Text(str(value)))

        console.print(table)

        console.print(
            "\n[green]SSL/TLS assessment completed.[/green]"
        )

        console.print(
            "[yellow]Only the negotiated TLS connection "
            "was assessed.[/yellow]"
        )

    except (OSError, ValueError) as error:

        console.print(
            f"SSL/TLS Error: {error}",
            style="red",
            markup=False
        )
