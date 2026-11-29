def assess_security(http_data):
    findings = []

    if http_data.get("status") != "success":
        return {
            "status": "not_assessed",
            "findings": []
        }

    for header in http_data.get("security_headers", []):
        if header.get("status") in ("missing", "empty"):
            findings.append({
                "category": "Security Configuration",
                "header": header.get("header"),
                "severity": "review_required",
                "evidence": header.get("status"),
                "confirmed_vulnerability": False
            })

    return {
        "status": "success",
        "finding_count": len(findings),
        "findings": findings,
        "confirmed_vulnerabilities": 0
    }
