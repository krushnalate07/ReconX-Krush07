def analyze_infrastructure(headers):
    headers = {
        str(k).lower(): str(v).strip()
        for k, v in headers.items()
        if str(v).strip()
    }

    evidence = []

    for name, category in (
        ("via", "proxy"),
        ("age", "cache"),
        ("cache-control", "cache_policy"),
        ("x-cache", "cache"),
        ("server", "server_metadata"),
    ):
        if name in headers:
            evidence.append({
                "category": category,
                "header": name,
                "value": headers[name]
            })

    observations = {
        "proxy_metadata_present": "via" in headers,
        "cache_metadata_present": (
            "age" in headers or "x-cache" in headers
        ),
        "server_metadata_present": "server" in headers,
        "cache_policy_present": "cache-control" in headers
    }

    return {
        "status": "success",
        "evidence": evidence,
        "observations": observations,
        "verification_method": "HTTP response metadata",
        "protection_effectiveness": "not_assessed",
        "proxy_indicator": "via" in headers,
        "cache_indicator": (
            "age" in headers or "x-cache" in headers
        ),
        "waf": "unknown",
        "waf_verified": False,
        "load_balancer": "unknown",
        "load_balancer_verified": False,
        "backend_count": None,
        "distribution_algorithm": None,
        "additional_http_requests": 0
    }
