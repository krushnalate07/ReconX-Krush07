import re
import json

from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from html import escape
from rich.console import Console
from rich.text import Text

from modules.live_recon import live_recon
from modules.live_recon import console as recon_console

console = Console()

REPORT_DIR = (
    Path(__file__).resolve().parent.parent / "reports"
)


def build_report_name(target, now):
    try:
        hostname = urlsplit(target).hostname or "unknown_target"
    except ValueError:
        hostname = "unknown_target"

    hostname = re.sub(
        r"[^a-zA-Z0-9.-]", "_", hostname.lower()
    ).strip(".-")[:120]

    hostname = hostname or "unknown_target"

    return (
        f"reconx_live_{hostname}_"
        + now.strftime("%Y%m%d_%H%M%S_%f")
    )


def run_live_report():
    target = input("Enter authorized HTTP/HTTPS URL: ").strip()

    if input(
        "Authorized to assess this target? [y/N]: "
    ).strip().lower() != "y":
        console.print("Assessment cancelled.")
        return

    with recon_console.capture() as capture:
        results = live_recon(target)

    output = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", capture.get())
    console.print(Text(output))

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    now = datetime.now().astimezone()
    name = build_report_name(target, now)

    data = {
        "framework": "ReconX",
        "version": "3.0.2",
        "mode": "Live Reconnaissance",
        "target": target,
        "generated_at": now.isoformat(),
        "output": output,
        "schema_version": 1,
        "assessment": results or {
            "status": "failed",
            "modules": {}
        },
        "limitations": [
            "Review individual module results.",
            "Missing headers are not confirmed vulnerabilities.",
            "Infrastructure topology is not verified."
        ]
    }

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>ReconX Live Report</title>
<style>
body {{
    background: #0b1120;
    color: #e2e8f0;
    font-family: monospace;
    padding: 30px;
}}
h1 {{ color: #22c55e; }}
pre {{
    background: #111827;
    padding: 20px;
    border: 1px solid #334155;
    overflow: auto;
}}
</style>
</head>
<body>
<h1>ReconX v3.0.2</h1>
<h2>Live Reconnaissance Report</h2>
<p>Target: {escape(target)}</p>
<p>Generated: {escape(now.isoformat())}</p>
<pre>{escape(output)}</pre>
</body>
</html>"""

    files = {
        "json": json.dumps(data, indent=4),
        "txt": output,
        "html": html
    }

    for extension, content in files.items():
        path = REPORT_DIR / f"{name}.{extension}"
        path.write_text(content, encoding="utf-8")
        console.print(Text(f"Created: {path}"))

    console.print(
        "Reports saved. Review individual results.",
        style="green"
    )


if __name__ == "__main__":
    run_live_report()
