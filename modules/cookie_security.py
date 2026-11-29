from http.cookies import SimpleCookie, CookieError


def assess_cookies(headers):
    results = []
    seen = set()
    parse_errors = 0

    for header in headers:
        cookie = SimpleCookie()

        try:
            cookie.load(header)
        except CookieError:
            parse_errors += 1
            continue

        if not cookie:
            parse_errors += 1
            continue

        for name, item in cookie.items():
            secure = bool(item["secure"])
            httponly = bool(item["httponly"])
            samesite = item["samesite"].lower()

            key = (
                name, item["domain"], item["path"],
                secure, httponly, samesite
            )

            if key in seen:
                continue

            seen.add(key)
            observations = []

            if not secure:
                observations.append("Secure attribute absent")

            if not httponly:
                observations.append("HttpOnly attribute absent")

            if not samesite:
                observations.append("SameSite not explicitly set")

            elif samesite not in ("strict", "lax", "none"):
                observations.append("Invalid SameSite value")

            elif samesite == "none" and not secure:
                observations.append(
                    "SameSite=None without Secure"
                )

            results.append({
                "name": name,
                "secure": secure,
                "httponly": httponly,
                "samesite": samesite or None,
                "observations": observations,
                "confirmed_vulnerability": False
            })

    return {
        "status": (
            "partial" if parse_errors
            else "success" if results
            else "not_observed"
        ),
        "cookie_count": len(results),
        "review_count": sum(
            bool(item["observations"])
            for item in results
        ),
        "parse_errors": parse_errors,
        "cookies": results,
        "cookie_values_stored": False,
        "authentication_tested": False,
        "additional_requests": 0
    }
