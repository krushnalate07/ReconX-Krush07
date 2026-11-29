import requests

from bs4 import BeautifulSoup
from urllib.parse import urlsplit
from rich.console import Console
from rich.table import Table
from rich.text import Text

console = Console()


def extract_metadata(headers, html):
    soup = BeautifulSoup(html, "html.parser")
    title = soup.find("title")
    generator = soup.find("meta", attrs={"name": "generator"})

    return {
        "Web Server": headers.get("Server", "Not disclosed"),
        "Backend Technology": headers.get(
            "X-Powered-By", "Not disclosed"
        ),
        "Content Type": headers.get(
            "Content-Type", "Unknown"
        ),
        "Page Title": (
            title.get_text(strip=True)
            if title else "Not found"
        ),
        "CMS / Generator": (
            generator.get("content", "Unknown")
            if generator else "Not disclosed"
        ),
    }


def analyze_live_technology(target):
    try:
        parsed = urlsplit(target.strip())

        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("Valid HTTPS URL required.")

        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL credentials are not allowed.")

        with requests.Session() as session:
            session.trust_env = False

            with session.get(
                target.strip(),
                timeout=10,
                verify=True,
                allow_redirects=False,
                stream=True
            ) as response:

                console.print(
                    f"HTTP Status: {response.status_code}"
                )

                if not 200 <= response.status_code < 300:
                    console.print(
                        "Normal page unavailable. Analysis skipped."
                    )
                    return

                html = response.raw.read(
                    1024 * 1024,
                    decode_content=True
                )

                results = extract_metadata(
                    response.headers, html
                )

        table = Table(title="Live Technology Metadata")
        table.add_column("Property")
        table.add_column("Observed Value")

        for name, value in results.items():
            table.add_row(name, Text(str(value)))

        console.print(table)

        console.print(
            "Visible metadata only. Technology identities "
            "are not independently verified."
        )

    except (requests.RequestException, OSError, ValueError) as error:
        console.print(Text(f"Analysis failed: {error}"))


if __name__ == "__main__":
    target = input("Enter authorized HTTPS URL: ")

    if input("Authorized to assess this target? [y/N]: ").strip().lower() == "y":
        analyze_live_technology(target)
    else:
        console.print("Assessment cancelled.")
