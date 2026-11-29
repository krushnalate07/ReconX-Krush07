import unittest

from modules.application_security_lab import (
    test_sql_security,
    test_xss_security,
    test_authentication_security
)
from modules.security_assessment import assess_security
from modules.subdomain_verification import verify_subdomains


class TestApplicationSecurity(unittest.TestCase):

    def test_sql(self):
        self.assertTrue(test_sql_security()["passed"])

    def test_xss(self):
        self.assertTrue(test_xss_security()["passed"])

    def test_authentication(self):
        self.assertTrue(
            test_authentication_security()["passed"]
        )

    def test_configuration_finding(self):
        result = assess_security({
            "status": "success",
            "security_headers": [
                {
                    "header": "Content-Security-Policy",
                    "status": "missing"
                }
            ]
        })
        self.assertEqual(result["finding_count"], 1)
        self.assertEqual(
            result["confirmed_vulnerabilities"], 0
        )

    def test_failed_http(self):
        result = assess_security({"status": "failed"})
        self.assertEqual(result["status"], "not_assessed")

    def test_empty_subdomains(self):
        result = verify_subdomains("example.test", [])
        self.assertEqual(result["checked_count"], 0)


if __name__ == "__main__":
    unittest.main()
