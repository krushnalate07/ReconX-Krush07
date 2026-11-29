import json
import requests
from bs4 import BeautifulSoup
from modules.cookie_security import assess_cookies

LAB_URL = "http://127.0.0.1:3000/"


def assess_application():
    with requests.Session() as session:
        session.trust_env = False

        with session.get(
            LAB_URL,
            timeout=10,
            allow_redirects=False,
            stream=True
        ) as response:

            body = response.raw.read(
                1024 * 1024,
                decode_content=True
            )

            soup = BeautifulSoup(body, "html.parser")

            headers = [
                "Content-Security-Policy",
                "X-Frame-Options",
                "X-Content-Type-Options",
                "Referrer-Policy",
                "Permissions-Policy"
            ]

            findings = [
                {
                    "header": name,
                    "status": (
                        "present"
                        if response.headers.get(name)
                        else "missing_or_empty"
                    )
                }
                for name in headers
            ]

            forms = []

            for form in soup.find_all("form"):
                forms.append({
                    "method": form.get(
                        "method", "GET"
                    ).upper(),
                    "password_fields": len(
                        form.find_all(
                            "input",
                            type="password"
                        )
                    )
                })

            return {
                "target": LAB_URL,
                "http_status": response.status_code,
                "page_title": (
                    soup.title.get_text(strip=True)
                    if soup.title else None
                ),
                "security_headers": findings,
                "cookie_security": assess_cookies(
                    response.raw.headers.getlist(
                        "Set-Cookie"
                    )
                ),
                "forms": forms,
                "sql_injection": "not_tested",
                "xss": "not_tested",
                "authentication": "not_tested",
                "javascript_executed": False,
                "http_requests": 1
            }


if __name__ == "__main__":
    try:
        print(json.dumps(
            assess_application(),
            indent=4
        ))
    except requests.RequestException as error:
        raise SystemExit(str(error))
