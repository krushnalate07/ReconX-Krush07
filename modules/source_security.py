import json
import re
from pathlib import Path

SOURCE = Path("/tmp/reconx-source-review")

RULES = {
    "SQL Query Review": r"\b(?:sequelize|db)\.query\s*\(",
    "HTML Rendering Review": r"\binnerHTML\b",
    "HTML Sanitization Review": r"\bbypassSecurityTrustHtml\s*\(",
    "Parameterized Query Evidence": r"\b(?:replacements|bind)\s*:"
}


def assess_source():
    findings = []
    scanned = 0
    skipped = 0

    for path in sorted(SOURCE.rglob("*")):
        if path.suffix not in (".ts", ".js", ".html"):
            continue

        if not path.is_file() or path.is_symlink():
            continue

        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                skipped += 1
                continue

            lines = path.read_text(
                encoding="utf-8"
            ).splitlines()
        except (OSError, UnicodeError):
            skipped += 1
            continue

        scanned += 1

        for number, line in enumerate(lines, 1):
            for category, pattern in RULES.items():
                if re.search(pattern, line):
                    findings.append({
                        "category": category,
                        "file": str(path.relative_to(SOURCE)),
                        "line": number,
                        "status": "manual_review_required",
                        "confirmed_vulnerability": False
                    })

    return {
        "mode": "Static Source Security Review",
        "files_scanned": scanned,
        "files_skipped": skipped,
        "review_candidates": len(findings),
        "confirmed_vulnerabilities": 0,
        "runtime_testing": False,
        "findings": findings
    }


if __name__ == "__main__":
    result = assess_source()

    directory = Path("reports")
    directory.mkdir(exist_ok=True)

    path = directory / "source_security_review.json"

    path.write_text(
        json.dumps(result, indent=4),
        encoding="utf-8"
    )

    print("Files scanned:", result["files_scanned"])
    print("Files skipped:", result["files_skipped"])
    print("Review candidates:", result["review_candidates"])

    for category in RULES:
        count = sum(
            f["category"] == category
            for f in result["findings"]
        )
        print(f"{category}: {count}")

    print("Report:", path)
