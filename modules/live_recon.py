from modules.cookie_security import assess_cookies
from modules.subdomain_verification import verify_subdomains
from modules.security_assessment import assess_security
from modules.live_subdomains import analyze_subdomains
from modules.live_infrastructure import analyze_infrastructure
from modules.live_page_metadata import extract_page_metadata
import requests

from urllib.parse import urlsplit, urljoin
from rich.console import Console
from rich.table import Table
from rich.text import Text

from modules.live_dns import analyze_live_dns
from modules.live_tls import analyze_live_tls
from modules.live_headers import HEADERS
from modules.live_technology import extract_metadata

from utils.live_console import console


def assess_transport(target, status, location=None):
    source = urlsplit(target)
    result = {
        "scheme": source.scheme,
        "encrypted_transport": source.scheme == "https",
        "redirect_observed": status in (301, 302, 303, 307, 308),
        "redirect_followed": False,
        "redirect_to_https": False,
        "redirect_same_host": False,
        "redirect_scheme": None,
        "redirect_hostname": None
    }

    if result["redirect_observed"] and location:
        try:
            destination = urlsplit(urljoin(target, location))
            if (
                destination.scheme in ("http", "https")
                and destination.hostname
                and destination.username is None
                and destination.password is None
            ):
                result["redirect_scheme"] = destination.scheme
                result["redirect_hostname"] = destination.hostname
                result["redirect_to_https"] = (
                    destination.scheme == "https"
                )
                result["redirect_same_host"] = (
                    destination.hostname == source.hostname
                )
        except ValueError:
            pass

    return result


def analyze_http(target):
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

                status = response.status_code
                headers = response.headers.copy()

                transport = assess_transport(
                    target, status, headers.get("Location")
                )

                console.print(
                    "Transport protocol:",
                    transport["scheme"].upper()
                )
                console.print(
                    "HTTPS redirect observed:",
                    transport["redirect_to_https"]
                )
                console.print(
                    "Redirect followed: No"
                )

                raw_headers = getattr(
                    response.raw, "headers", None
                )

                getlist = getattr(
                    raw_headers, "getlist", None
                )

                cookie_headers = (
                    getlist("Set-Cookie")
                    if callable(getlist)
                    else []
                )

                if not isinstance(cookie_headers, list):
                    cookie_headers = []

                cookie_data = assess_cookies(cookie_headers)

                console.print(f"HTTP Status: {status}")

                page_assessed = False
                html = b""

                if 200 <= status < 300:
                    content_type = headers.get(
                        "Content-Type", ""
                    ).lower()

                    if "text/html" in content_type or "application/xhtml+xml" in content_type:
                        try:
                            html = response.raw.read(
                                1024 * 1024,
                                decode_content=True
                            )
                            page_assessed = bool(html)
                        except Exception:
                            console.print(
                                "Body unavailable. Headers retained."
                            )
                else:
                    console.print(
                        "Non-success response. Header findings "
                        "apply only to this response.",
                        style="yellow"
                    )

        table = Table(title="Security Headers")
        table.add_column("Header")
        table.add_column("Status")
        table.add_column("Actual Value")

        findings = []
        present = 0
        missing = 0
        empty = 0

        for name in HEADERS:
            value = headers.get(name)

            if value is None:
                state = "Missing"
                missing += 1
            elif not value.strip():
                state = "Empty"
                empty += 1
            else:
                state = "Present"
                present += 1

            findings.append({
                "header": name,
                "status": state.lower(),
                "value": value
            })

            table.add_row(
                name,
                state,
                Text(value if value is not None else "Not returned")
            )

        console.print(table)
        console.print(f"Present: {present}")
        console.print(f"Missing: {missing}")
        console.print(f"Empty: {empty}")

        console.print(
            "Missing headers are not confirmed vulnerabilities."
        )


        recommendations = {
            "Strict-Transport-Security":
                "Consider HSTS after confirming HTTPS readiness.",
            "Content-Security-Policy":
                "Define and test a suitable content security policy.",
            "X-Frame-Options":
                "Review framing restrictions or CSP frame-ancestors.",
            "X-Content-Type-Options":
                "Consider setting nosniff.",
            "Referrer-Policy":
                "Review referrer information exposure.",
            "Permissions-Policy":
                "Restrict unnecessary browser capabilities.",
            "Cross-Origin-Opener-Policy":
                "Review browsing context isolation requirements.",
            "Cross-Origin-Resource-Policy":
                "Review cross-origin resource access requirements."
        }

        advice = [
            {
                "header": item["header"],
                "observation": item["status"],
                "recommendation": recommendations[item["header"]],
                "classification": "configuration_review"
            }
            for item in findings
            if item["status"] in ("missing", "empty")
        ]

        review = Table(title="Security Recommendations")
        review.add_column("Header")
        review.add_column("Recommendation")

        for item in advice:
            review.add_row(
                item["header"],
                item["recommendation"]
            )

        console.print(review)
        console.print(
            "Recommendations require application-specific review."
        )

        metadata = extract_metadata(headers, html or b"<html></html>")
        if page_assessed:
            metadata.update(extract_page_metadata(html))
        else:
            metadata["Page Title"] = "Not assessed"
            metadata["CMS / Generator"] = "Not assessed"

        table = Table(title="Technology Metadata")
        table.add_column("Property")
        table.add_column("Observed Value")

        for name, value in metadata.items():
            table.add_row(name, Text(str(value)))

        console.print(table)

        infrastructure = Table(
            title="Infrastructure Observations"
        )
        infrastructure.add_column("Property")
        infrastructure.add_column("Result")

        infrastructure.add_row(
            "WAF Protection",
            "Unknown - not independently tested"
        )

        infrastructure.add_row(
            "Load Balancer",
            "Unknown - topology not verified"
        )

        infrastructure.add_row(
            "Backend Count",
            "Not determined"
        )

        infrastructure.add_row(
            "Distribution Algorithm",
            "Not determined"
        )

        infrastructure.add_row(
            "Server Metadata",
            Text(headers.get("Server", "Not disclosed"))
        )

        infrastructure.add_row(
            "Cache Metadata",
            Text(headers.get("Cache-Control", "Not disclosed"))
        )


        evidence = {}

        for name in (
            "Server",
            "Via",
            "Cache-Control",
            "Age",
            "Content-Type",
            "Content-Encoding",
            "Vary"
        ):
            value = headers.get(name)

            if value and value.strip():
                evidence[name] = value.strip()

        infrastructure.add_row(
            "Proxy Metadata",
            Text(evidence.get("Via", "Not disclosed"))
        )

        infrastructure.add_row(
            "Cache Age",
            Text(evidence.get("Age", "Not disclosed"))
        )

        infrastructure.add_row(
            "Content Encoding",
            Text(evidence.get(
                "Content-Encoding", "Not disclosed"
            ))
        )

        infrastructure.add_row(
            "Response Variation",
            Text(evidence.get("Vary", "Not disclosed"))
        )


        indicators = {
            "proxy_header_observed": bool(evidence.get("Via")),
            "cache_age_observed": "Age" in evidence,
            "cache_policy_observed": "Cache-Control" in evidence,
            "waf_verified": False,
            "load_balancer_verified": False
        }

        for name, observed in indicators.items():
            infrastructure.add_row(
                name.replace("_", " ").title(),
                "Yes" if observed else "No"
            )

        live_infra = analyze_infrastructure(headers)

        infrastructure.add_row(
            "Public Infrastructure Evidence",
            str(len(live_infra["evidence"]))
        )

        infrastructure.add_row(
            "Additional HTTP Requests",
            "0"
        )

        console.print(infrastructure)
        console.print(
            "Multiple DNS addresses do not prove "
            "load balancing or backend count."
        )

        cookie_table = Table(
            title="Cookie Security Assessment"
        )
        cookie_table.add_column("Cookie")
        cookie_table.add_column("Secure")
        cookie_table.add_column("HttpOnly")
        cookie_table.add_column("SameSite")

        for item in cookie_data["cookies"]:
            cookie_table.add_row(
                Text(item["name"]),
                "Yes" if item["secure"] else "No",
                "Yes" if item["httponly"] else "No",
                Text(item["samesite"] or "Not set")
            )

        console.print(cookie_table)
        console.print(
            "Cookie assessment:",
            cookie_data["status"]
        )
        console.print(
            "Cookie configuration reviews:",
            cookie_data["review_count"]
        )
        console.print(
            "Authentication behavior not tested."
        )

        console.print("HTTP Requests: 1")
        console.print("Metadata identities are not independently verified.")

        return {
            "status": "success" if page_assessed else "partial",
            "http_status": status,
            "transport_security": transport,
            "page_assessed": page_assessed,
            "security_headers": findings,
            "cookie_security": cookie_data,
            "recommendations": advice,
            "header_counts": {
                "present": present,
                "missing": missing,
                "empty": empty
            },
            "technology": metadata,
            "infrastructure": {
                "waf": "unknown",
                "load_balancer": "unknown",
                "backend_count": None,
                "algorithm": None,
                "server": headers.get("Server"),
                "cache_control": headers.get("Cache-Control"),
                "response_evidence": evidence,
                "live_analysis": live_infra,
                "indicators": indicators
            }
        }

    except Exception as error:
        if isinstance(error, requests.exceptions.SSLError):
            error_type = "tls_error"
            reason = "HTTPS verification or TLS connection failed."
        elif isinstance(error, requests.exceptions.Timeout):
            error_type = "timeout"
            reason = "HTTP request timed out."
        elif isinstance(error, requests.exceptions.ConnectionError):
            error_type = "connection_error"
            reason = "HTTP connection failed or was interrupted."
        elif isinstance(error, requests.exceptions.RequestException):
            error_type = "request_error"
            reason = "HTTP request could not be completed."
        else:
            error_type = "analysis_error"
            reason = "HTTP analysis could not be completed."

        console.print(
            Text(f"HTTP Analysis Failed: {error}"),
            style="red"
        )

        console.print(Text(f"Failure category: {error_type}"))
        console.print(Text(f"Reason: {reason}"))

        table = Table(title="Security Headers")
        table.add_column("Header")
        table.add_column("Status")
        table.add_column("Actual Value")

        findings = []

        for name in HEADERS:
            table.add_row(
                name,
                "Not Assessed",
                "Unavailable"
            )

            findings.append({
                "header": name,
                "status": "not_assessed",
                "value": None
            })

        console.print(table)
        console.print("Security Headers Assessment: Not Assessed")
        console.print(f"Not assessed: {len(findings)}")
        console.print("Cookie assessment: Not Assessed")
        console.print("Technology assessment: Not Assessed")
        console.print(
            "Unavailable evidence must not be classified "
            "as missing security controls."
        )

        return {
            "status": "failed",
            "error": str(error),
            "error_type": error_type,
            "reason": reason,
            "http_status": None,
            "page_assessed": False,
            "security_headers": findings,
            "header_counts": {
                "present": 0,
                "missing": 0,
                "empty": 0,
                "not_assessed": len(findings)
            },
            "cookie_security": {
                "status": "not_assessed",
                "cookies": []
            },
            "recommendations": []
        }


def safe_module(function, target):
    try:
        result = function(target)
        if not isinstance(result, dict):
            return {"status": "failed", "error": "No result"}
        return result
    except Exception as error:
        console.print(
            Text(f"Module failed: {error}"),
            style="red"
        )
        return {
            "status": "failed",
            "error": str(error)
        }


def live_recon(target):
    target = target.strip()

    try:
        parsed = urlsplit(target)

        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in (
                None, 443 if parsed.scheme == "https" else 80
            )
        ):
            raise ValueError(
                "Valid HTTP port 80 or HTTPS port 443 URL required."
            )

    except ValueError as error:
        console.print(Text(str(error)), style="red")
        return

    console.rule("ReconX Live Reconnaissance")
    console.print(Text(f"Target: {target}"))

    console.rule("01 - DNS & IP Discovery")
    dns_data = safe_module(analyze_live_dns, target)

    console.rule("02 - SSL/TLS Assessment")
    if parsed.scheme == "https":
        tls_data = safe_module(analyze_live_tls, target)
    else:
        tls_data = {
            "status": "not_applicable",
            "reason": "HTTP target"
        }
        console.print("TLS assessment: Not applicable to HTTP")

    console.rule("03 - HTTP & Security Headers")
    http_data = safe_module(analyze_http, target)

    console.rule("04 - Certificate Subdomain Evidence")
    subdomain_data = analyze_subdomains(target, tls_data)

    verification = verify_subdomains(
        subdomain_data["scope"],
        subdomain_data["candidates"]
    )

    subdomain_data["verification"] = verification

    subdomain_data["dns_verified"] = (
        verification["checked_count"] > 0
        and verification["checked_count"]
        == verification["candidate_count"]
        and all(
            not item["failed_queries"]
            for item in verification["results"]
        )
    )

    table = Table(title="Subdomain DNS Verification")
    table.add_column("Hostname")
    table.add_column("DNS Status")
    table.add_column("IP Addresses")

    for item in verification["results"]:
        table.add_row(
            Text(item["hostname"]),
            Text(item["status"]),
            Text(", ".join(item["addresses"]) or "None observed")
        )

    console.print(table)

    console.print(
        "Total candidates:",
        verification["candidate_count"]
    )
    console.print(
        "DNS checked:",
        verification["checked_count"]
    )
    console.print(
        "DNS resolved:",
        verification["resolved_count"]
    )
    console.print(
        "Unchecked candidates:",
        verification["candidate_count"]
        - verification["checked_count"]
    )

    console.print(
        "Discovery coverage: certificate-derived names only."
    )
    console.print(
        "DNS resolution does not confirm a running web application."
    )

    console.rule("05 - Security Configuration Assessment")

    security_data = assess_security(http_data, tls_data)

    security_table = Table(
        title="Security Configuration Findings"
    )
    security_table.add_column("Category")
    security_table.add_column("Check")
    security_table.add_column("Evidence")
    security_table.add_column("Recommendation")

    for item in security_data["findings"]:
        security_table.add_row(
            Text(str(item["category"])),
            Text(str(item["header"])),
            Text(str(item["evidence"])),
            Text(str(item["recommendation"]))
        )

    console.print(security_table)
    console.print(
        "Security assessment:", security_data["status"]
    )
    console.print(
        "Confirmed vulnerabilities:",
        security_data["confirmed_vulnerabilities"]
    )
    console.print(
        "Exploit testing: Not performed"
    )

    console.print(
        "HTTP security coverage:",
        "Assessed" if security_data["http_assessed"]
        else "Not Assessed"
    )

    console.print(
        "TLS security coverage:",
        "Assessed" if security_data["tls_assessed"]
        else "Not Assessed"
    )

    console.print(
        "Zero confirmed vulnerabilities does not "
        "establish that a target is secure."
    )

    console.print(
        "Configuration findings:",
        security_data.get("finding_count", 0)
    )

    console.print(
        "Missing headers alone do not confirm vulnerabilities."
    )


    console.rule("Reconnaissance Finished")
    console.print(
        "Review individual results for failures and limitations."
    )


    modules = {
        "dns": dns_data or {"status": "failed"},
        "tls": tls_data or {"status": "failed"},
        "http": http_data or {"status": "failed"}
    }

    states = [
        item["status"]
        for item in modules.values()
        if item["status"] != "not_applicable"
    ]

    overall = (
        "success" if all(s == "success" for s in states)
        else "failed" if all(s == "failed" for s in states)
        else "partial"
    )

    console.print(f"Assessment Status: {overall}")

    return {
        "status": overall,
        "modules": modules,
        "subdomain_evidence": subdomain_data,
        "security_assessment": security_data
    }


if __name__ == "__main__":
    target = input("Enter authorized HTTP/HTTPS URL: ")

    if input("Authorized to assess this target? [y/N]: ").strip().lower() == "y":
        live_recon(target)
    else:
        console.print("Assessment cancelled.")
