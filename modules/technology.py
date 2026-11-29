
import requests
from bs4 import BeautifulSoup
from rich.console import Console
from rich.table import Table
from rich.text import Text

from utils.validator import validate_target
from utils.http_client import create_session

console = Console()


def detect_technology(target):

    console.print(
        "\n[bold cyan]Starting Technology Fingerprinting...[/bold cyan]"
    )

    try:

        target = validate_target(target)

        with create_session(target) as session:

            with session.get(
                target,
                timeout=10,
                allow_redirects=False,
                stream=True
            ) as response:

                headers = response.headers.copy()
                status = response.status_code

                html = response.raw.read(
                    1024 * 1024,
                    decode_content=True
                )

    except (requests.RequestException, ValueError) as error:

        console.print(
            f"Error: {error}",
            style="red",
            markup=False
        )
        return

    soup = BeautifulSoup(html, "html.parser")

    table = Table(
        title="Technology Fingerprinting Results",
        border_style="cyan"
    )

    table.add_column("Category", style="cyan")
    table.add_column("Detected Information")

    def add_result(category, value):
        table.add_row(category, Text(str(value)))

    add_result("HTTP Status", status)

    add_result(
        "Web Server",
        headers.get("Server", "Not disclosed")
    )

    add_result(
        "Backend Technology",
        headers.get("X-Powered-By", "Not disclosed")
    )

    add_result(
        "Content Type",
        headers.get("Content-Type", "Unknown")
    )

    title = soup.find("title")

    add_result(
        "Page Title",
        title.get_text(strip=True)
        if title else "Not found"
    )

    generator = soup.find(
        "meta",
        attrs={"name": "generator"}
    )

    add_result(
        "CMS / Generator",
        generator.get("content", "Unknown")
        if generator else "Not disclosed"
    )

    add_result(
        "External Script References",
        len(soup.find_all("script", src=True))
    )

    add_result(
        "Stylesheet References",
        len(soup.find_all("link", rel="stylesheet"))
    )

    console.print(table)

    console.print(
        "\n[green]Technology analysis completed.[/green]"
    )

    console.print(
        "[yellow]Results are based on visible metadata "
        "and are not independently verified.[/yellow]"
    )
