import unittest
from unittest.mock import patch

from modules.live_recon import (
    assess_transport, live_recon
)
from modules.security_assessment import assess_security


class TestTransportSecurity(unittest.TestCase):

    def test_https_redirect(self):
        result = assess_transport(
            "http://example.test",
            301,
            "https://example.test/"
        )
        self.assertTrue(result["redirect_to_https"])
        self.assertTrue(result["redirect_same_host"])
        self.assertFalse(result["redirect_followed"])

    def test_relative_redirect(self):
        result = assess_transport(
            "http://example.test", 302, "/home"
        )
        self.assertFalse(result["redirect_to_https"])

    def test_external_redirect(self):
        result = assess_transport(
            "http://example.test",
            301,
            "https://other.test/"
        )
        self.assertFalse(result["redirect_same_host"])

    def test_no_redirect(self):
        result = assess_transport(
            "http://example.test", 200
        )
        self.assertFalse(result["redirect_observed"])
        self.assertFalse(result["encrypted_transport"])

    def test_unencrypted_http_finding(self):
        result = assess_security({
            "status": "success",
            "transport_security": assess_transport(
                "http://example.test", 200
            )
        })
        self.assertEqual(result["finding_count"], 1)

    def test_https_redirect_configuration(self):
        result = assess_security({
            "status": "partial",
            "transport_security": assess_transport(
                "http://example.test",
                301,
                "https://example.test/"
            )
        })
        self.assertEqual(result["finding_count"], 0)

    def test_downgrade_redirect(self):
        result = assess_security({
            "status": "partial",
            "transport_security": assess_transport(
                "https://example.test",
                302,
                "http://example.test/"
            )
        })
        self.assertEqual(result["finding_count"], 1)

    def test_http_hsts_not_applicable(self):
        result = assess_security({
            "status": "partial",
            "transport_security": assess_transport(
                "http://example.test",
                301,
                "https://example.test/"
            ),
            "security_headers": [{
                "header": "Strict-Transport-Security",
                "status": "missing"
            }]
        })
        self.assertEqual(result["finding_count"], 0)

    @patch("modules.live_recon.analyze_http")
    @patch("modules.live_recon.analyze_live_tls")
    @patch("modules.live_recon.analyze_live_dns")
    def test_http_target(self, dns, tls, http):
        dns.return_value = {"status": "success"}
        http.return_value = {"status": "success"}

        result = live_recon("http://example.test")

        self.assertEqual(result["status"], "success")
        self.assertEqual(
            result["modules"]["tls"]["status"],
            "not_applicable"
        )
        tls.assert_not_called()

    def test_invalid_http_port(self):
        self.assertIsNone(
            live_recon("http://example.test:443")
        )


if __name__ == "__main__":
    unittest.main()
