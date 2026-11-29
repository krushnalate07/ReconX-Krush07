import unittest

from modules.security_assessment import assess_security


class TestSecurityConfiguration(unittest.TestCase):

    def check_header(self, name, value):
        return assess_security({
            "status": "success",
            "security_headers": [{
                "header": name,
                "status": "present",
                "value": value
            }]
        })

    def test_disabled_hsts(self):
        result = self.check_header(
            "Strict-Transport-Security", "max-age=0"
        )
        self.assertEqual(result["finding_count"], 1)

    def test_valid_hsts(self):
        result = self.check_header(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains"
        )
        self.assertEqual(result["finding_count"], 0)

    def test_invalid_hsts(self):
        result = self.check_header(
            "Strict-Transport-Security", "max-age=abc"
        )
        self.assertEqual(result["finding_count"], 1)

    def test_csp_review(self):
        result = self.check_header(
            "Content-Security-Policy",
            "script-src 'unsafe-eval'"
        )
        self.assertEqual(result["finding_count"], 1)

    def test_invalid_frame_options(self):
        result = self.check_header(
            "X-Frame-Options", "ALLOWALL"
        )
        self.assertEqual(result["finding_count"], 1)

    def test_valid_nosniff(self):
        result = self.check_header(
            "X-Content-Type-Options", "nosniff"
        )
        self.assertEqual(result["finding_count"], 0)

    def test_cookie_integration(self):
        result = assess_security({
            "status": "success",
            "cookie_security": {
                "cookies": [{
                    "name": "session",
                    "observations": [
                        "Secure attribute absent"
                    ]
                }]
            }
        })
        self.assertEqual(result["finding_count"], 1)

    def test_certificate_expiry(self):
        result = assess_security(
            {"status": "success"},
            {
                "status": "success",
                "properties": {"Days Remaining": 10}
            }
        )
        self.assertEqual(result["finding_count"], 1)

    def test_certificate_failure(self):
        result = assess_security(
            {"status": "failed"},
            {
                "status": "failed",
                "error_type": "certificate_verification",
                "verification_message": "certificate expired"
            }
        )
        self.assertEqual(result["finding_count"], 1)
        self.assertEqual(
            result["confirmed_vulnerabilities"], 0
        )

    def test_partial_http(self):
        result = assess_security({
            "status": "partial",
            "security_headers": [{
                "header": "Content-Security-Policy",
                "status": "missing"
            }]
        })
        self.assertEqual(result["finding_count"], 1)
        self.assertEqual(result["status"], "partial")

    def test_version_disclosure(self):
        result = assess_security({
            "status": "success",
            "technology": {
                "Web Server": "ExampleServer/1.2.3"
            }
        })
        self.assertEqual(result["finding_count"], 1)

    def test_no_exploitation(self):
        result = assess_security({"status": "success"})
        self.assertFalse(result["exploitation_performed"])
        self.assertEqual(result["additional_requests"], 0)


if __name__ == "__main__":
    unittest.main()
