import re


def assess_security(http_data, tls_data=None):
    findings = []
    tls_data = tls_data or {}

    def add(category, name, evidence, recommendation):
        findings.append({
            "category": category,
            "header": name,
            "severity": "review_required",
            "evidence": evidence,
            "recommendation": recommendation,
            "confirmed_vulnerability": False
        })

    http_available = http_data.get("status") in (
        "success", "partial"
    )

    if http_available:
        transport = http_data.get("transport_security", {})

        if transport.get("scheme") == "http":
            if not (
                transport.get("redirect_to_https")
                and transport.get("redirect_same_host")
            ):
                add(
                    "Transport Security",
                    "Unencrypted HTTP",
                    "No same-host HTTPS redirect observed",
                    "Review HTTPS enforcement."
                )

        elif (
            transport.get("scheme") == "https"
            and transport.get("redirect_scheme") == "http"
        ):
            add(
                "Transport Security",
                "HTTPS Downgrade Redirect",
                "HTTPS response redirects to HTTP",
                "Review redirect destination and HTTPS enforcement."
            )

        for item in http_data.get("security_headers", []):
            name = item.get("header", "")
            state = item.get("status")
            value = (item.get("value") or "").strip()
            lower = value.lower()

            if (
                name == "Strict-Transport-Security"
                and transport.get("scheme") == "http"
            ):
                continue

            if state in ("missing", "empty"):
                add(
                    "Security Configuration",
                    name, state,
                    "Review whether this header is required."
                )
                continue

            if not value:
                continue

            if name == "Strict-Transport-Security":
                ages = re.findall(
                    r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?=;|$)",
                    lower
                )

                if len(ages) != 1:
                    add(
                        "Transport Security", name,
                        "Missing or ambiguous max-age",
                        "Configure a valid HSTS policy."
                    )
                elif int(ages[0]) == 0:
                    add(
                        "Transport Security", name,
                        "HSTS disabled by max-age=0",
                        "Review HTTPS readiness and HSTS policy."
                    )

            elif name == "Content-Security-Policy":
                directives = {}

                for part in lower.split(";"):
                    tokens = part.split()
                    if tokens:
                        directives.setdefault(
                            tokens[0], tokens[1:]
                        )

                for directive in (
                    "default-src", "script-src",
                    "script-src-elem"
                ):
                    tokens = directives.get(directive, [])

                    for token in (
                        "'unsafe-inline'",
                        "'unsafe-eval'", "*"
                    ):
                        if token in tokens:
                            add(
                                "Content Security", name,
                                f"{directive} contains {token}",
                                "Review effective CSP restrictions."
                            )

            elif name == "X-Frame-Options":
                if lower not in ("deny", "sameorigin"):
                    add(
                        "Framing Protection", name,
                        "Unrecognized or unsupported value",
                        "Review DENY, SAMEORIGIN or CSP frame-ancestors."
                    )

            elif name == "X-Content-Type-Options":
                if lower != "nosniff":
                    add(
                        "MIME Protection", name,
                        "Value is not nosniff",
                        "Review X-Content-Type-Options configuration."
                    )

            elif name == "Referrer-Policy":
                if lower.split(",")[-1].strip() == "unsafe-url":
                    add(
                        "Privacy Configuration", name,
                        "unsafe-url policy observed",
                        "Review referrer information exposure."
                    )

        cookies = http_data.get("cookie_security", {})

        for cookie in cookies.get("cookies", []):
            for observation in cookie.get("observations", []):
                add(
                    "Cookie Security",
                    cookie.get("name", "Unknown cookie"),
                    observation,
                    "Review cookie purpose and security attributes."
                )

        metadata = http_data.get("technology", {})

        for name in ("Web Server", "Backend Technology"):
            value = str(metadata.get(name, ""))

            if re.search(r"/\d+(?:\.\d+)+", value):
                add(
                    "Information Disclosure", name,
                    value,
                    "Review unnecessary version disclosure."
                )

    tls_available = tls_data.get("status") == "success"

    if tls_available:
        properties = tls_data.get("properties", {})
        days = properties.get("Days Remaining")

        if isinstance(days, int) and days <= 30:
            add(
                "Certificate Security",
                "Certificate Expiry",
                f"{days} days remaining",
                "Review certificate renewal schedule."
            )

        version = properties.get("TLS Version")

        if version in ("SSLv3", "TLSv1", "TLSv1.1"):
            add(
                "Transport Security",
                "TLS Version", version,
                "Review support for obsolete TLS protocols."
            )

    elif tls_data.get("error_type") == "certificate_verification":
        add(
            "Certificate Security",
            "Certificate Verification",
            tls_data.get("verification_message", "Failed"),
            "Review certificate trust, validity and hostname."
        )

    assessed = (
        http_available or tls_available or bool(findings)
    )

    return {
        "status": (
            "not_assessed" if not assessed
            else "success" if http_data.get("status") == "success"
            else "partial"
        ),
        "finding_count": len(findings),
        "findings": findings,
        "confirmed_vulnerabilities": 0,
        "http_assessed": http_available,
        "tls_assessed": tls_available,
        "additional_requests": 0,
        "exploitation_performed": False
    }
