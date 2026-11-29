import json
from pathlib import Path
from rich.console import Console
from rich.table import Table

console = Console()


def review_infrastructure(path):
    data = json.loads(
        Path(path).read_text(encoding="utf-8")
    )

    if not isinstance(data, dict):
        raise ValueError("JSON object required.")

    names = data.get("subdomains", [])

    if not isinstance(names, list):
        raise ValueError("Subdomains must be a list.")

    subdomains = sorted({
        name.strip().lower().rstrip(".")
        for name in names
        if isinstance(name, str) and name.strip()
    })

    result = {
        "source": "owner_provided_configuration",
        "independently_verified": False,
        "subdomains": subdomains,
        "subdomain_count": len(subdomains),
        "waf": data.get("waf"),
        "load_balancer": data.get("load_balancer")
    }

    table = Table(title="Infrastructure Configuration")
    table.add_column("Property")
    table.add_column("Reported Value")

    for key, value in result.items():
        table.add_row(
            key,
            json.dumps(value, ensure_ascii=False)
        )

    console.print(table)
    console.print(
        "Owner-provided data; not independently verified."
    )

    return result


if __name__ == "__main__":
    try:
        review_infrastructure(
            input("Configuration JSON path: ").strip()
        )
    except (OSError, ValueError) as error:
        console.print(str(error), markup=False)
