import requests

from urllib.parse import urlsplit
from rich.console import Console
from rich.table import Table
from rich.text import Text

console = Console()

HEADERS = {
    "Strict-Transport-Security": "HTTPS enforcement",
    "Content-Security-Policy": "Content restrictions",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME sniffing protection",
    "Referrer-Policy": "Referrer privacy",
    "Permissions-Policy": "Browser feature restrictions",
    "Cross-Origin-Opener-Policy": "Browsing context isolation",
    "Cross-Origin-Resource-Policy": "Resource isolation",
}


def analyze_live_headers(target):
    target = target.strip()
    parsed = urlsplit(target)

    if parsed.scheme != "https" or not parsed.hostname:
        console.print("Enter a valid HTTPS URL.")
        return

    if parsed.username is not None or parsed.password is not None:
        console.print("URL credentials are not allowed.")
        return

    console.print("\nAuthorized HTTPS Header Analysis")
    console.print(Text(target))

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
                headers = response.headers.copy()
                status = response.status_code

    except (requests.RequestException, ValueError) as error:
        console.print(Text(f"Request failed: {error}"))
        return

    console.print(f"HTTP Status: {status}")

    if not 200 <= status < 300:
        console.print(
            "Non-success response. Findings apply "
            "only to the received response.",
            style="yellow"
        )

    table = Table(title="Live Security Headers")
    table.add_column("Header")
    table.add_column("Status")
    table.add_column("Actual Value")
    table.add_column("Purpose")

    present = 0
    missing = 0

    for name, purpose in HEADERS.items():
        value = headers.get(name, "").strip()

        if value:
            state = "[green]Present[/green]"
            present += 1
        else:
            state = "[yellow]Missing[/yellow]"
            missing += 1

        table.add_row(
            name,
            state,
            Text(value or "Not returned"),
            purpose
        )

    console.print(table)
    console.print(f"Total Checked: {len(HEADERS)}")
    console.print(f"Present: {present}")
    console.print(f"Missing: {missing}")

    console.print(
        "Missing headers are not automatically "
        "confirmed vulnerabilities.",
        style="yellow"
    )


if __name__ == "__main__":
    target = input("Enter authorized HTTPS URL: ")

    if input("Authorized to assess this target? [y/N]: ").lower() == "y":
        analyze_live_headers(target)
    else:
        console.print("Assessment cancelled.")
