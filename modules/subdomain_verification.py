import dns.resolver
import dns.exception


def verify_subdomains(hostname, candidates):
    hostname = hostname.lower().rstrip(".")
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 3

    names = sorted({
        name.strip().lower().rstrip(".")
        for name in candidates
        if isinstance(name, str)
        and "*" not in name
        and name.strip().lower().rstrip(".").endswith(
            "." + hostname
        )
    })

    results = []

    for name in names[:10]:
        addresses = set()
        errors = []

        for record_type in ("A", "AAAA"):
            try:
                answers = resolver.resolve(
                    name, record_type, search=False
                )

                addresses.update(
                    record.to_text()
                    for record in answers
                )

            except dns.resolver.NXDOMAIN:
                break

            except dns.resolver.NoAnswer:
                continue

            except (dns.exception.DNSException, OSError):
                errors.append(record_type)

        results.append({
            "hostname": name,
            "addresses": sorted(addresses),
            "status": (
                "resolved" if addresses
                else "unknown" if errors
                else "no_address"
            ),
            "failed_queries": errors
        })

    return {
        "candidate_count": len(names),
        "checked_count": len(results),
        "resolved_count": sum(
            item["status"] == "resolved"
            for item in results
        ),
        "results": results,
        "complete_discovery": False
    }
