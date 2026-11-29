import json
from datetime import datetime, timezone
from pathlib import Path

from modules.web_security_lab import assess_application
from modules.browser_security_lab import assess_browser
from modules.authentication_lab import assess_authentication


def run_assessment():
    results = {}

    checks = {
        "application": assess_application,
        "browser": assess_browser,
        "authentication": assess_authentication
    }

    for name, function in checks.items():
        try:
            results[name] = {
                "execution": "completed",
                "result": function()
            }
        except Exception as error:
            results[name] = {
                "execution": "failed",
                "error": str(error)
            }

    report = {
        "framework": "ReconX",
        "mode": "Local Application Assessment",
        "target": "http://127.0.0.1:3000",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "results": results,
        "sql_injection": "not_tested",
        "xss": "not_tested",
        "complete_security_assessment": False
    }

    directory = Path("reports")
    directory.mkdir(exist_ok=True)

    stamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    path = directory / f"application_{stamp}.json"

    path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    for name, result in results.items():
        print(f"{name}: {result['execution']}")

    print(f"Report: {path}")

    return report


if __name__ == "__main__":
    run_assessment()
