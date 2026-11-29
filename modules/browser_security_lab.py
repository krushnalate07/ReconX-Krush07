import json
from playwright.sync_api import sync_playwright

LAB_URL = "http://127.0.0.1:3000"


def assess_browser():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        try:
            context = browser.new_context()

            context.route(
                "**/*",
                lambda route: route.continue_()
                if route.request.url.startswith(
                    LAB_URL + "/"
                )
                else route.abort()
            )

            page = context.new_page()

            response = page.goto(
                LAB_URL + "/#/login",
                wait_until="domcontentloaded",
                timeout=30000
            )

            page.locator(
                'input[type="password"]'
            ).first.wait_for(timeout=15000)

            fields = page.locator("input").evaluate_all(
                """elements => elements.map(e => ({
                    type: e.type,
                    name: e.name || null,
                    id: e.id || null,
                    required: e.required,
                    autocomplete:
                        e.getAttribute('autocomplete')
                }))"""
            )

            return {
                "target": LAB_URL,
                "http_status": response.status,
                "page_title": page.title(),
                "javascript_rendered": True,
                "login_form_detected": True,
                "input_fields": fields,
                "password_fields": sum(
                    f["type"] == "password"
                    for f in fields
                ),
                "credentials_submitted": False,
                "sql_injection": "not_tested",
                "xss": "not_tested",
                "authentication": "form_inspected"
            }

        finally:
            browser.close()


if __name__ == "__main__":
    print(json.dumps(
        assess_browser(),
        indent=4
    ))
