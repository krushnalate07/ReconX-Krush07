import unittest
from unittest.mock import patch

from modules.live_recon import live_recon
from modules.live_technology import extract_metadata


class TestLiveRecon(unittest.TestCase):

    def test_invalid_scheme(self):
        self.assertIsNone(
            live_recon("ftp://example.test")
        )

    def test_missing_hostname(self):
        self.assertIsNone(
            live_recon("https://")
        )

    def test_credentials_rejected(self):
        self.assertIsNone(
            live_recon("https://user:pass@example.test")
        )

    def test_invalid_port(self):
        self.assertIsNone(
            live_recon("https://example.test:abc")
        )

    def test_nonstandard_port(self):
        self.assertIsNone(
            live_recon("https://example.test:8443")
        )

    def test_empty_target(self):
        self.assertIsNone(live_recon(""))

    @patch("modules.live_recon.analyze_http")
    @patch("modules.live_recon.analyze_live_tls")
    @patch("modules.live_recon.analyze_live_dns")
    def test_success(self, dns, tls, http):
        for module in (dns, tls, http):
            module.return_value = {"status": "success"}

        result = live_recon("https://example.test")

        self.assertEqual(result["status"], "success")

        for module in (dns, tls, http):
            module.assert_called_once_with(
                "https://example.test"
            )

    @patch("modules.live_recon.analyze_http")
    @patch("modules.live_recon.analyze_live_tls")
    @patch("modules.live_recon.analyze_live_dns")
    def test_partial(self, dns, tls, http):
        dns.return_value = {"status": "success"}
        tls.return_value = {"status": "failed"}
        http.return_value = {"status": "success"}

        result = live_recon("https://example.test")

        self.assertEqual(result["status"], "partial")

    @patch("modules.live_recon.analyze_http")
    @patch("modules.live_recon.analyze_live_tls")
    @patch("modules.live_recon.analyze_live_dns")
    def test_failed(self, dns, tls, http):
        for module in (dns, tls, http):
            module.return_value = {"status": "failed"}

        result = live_recon("https://example.test")

        self.assertEqual(result["status"], "failed")

    def test_actual_metadata(self):
        result = extract_metadata(
            {"Server": "TestServer"},
            b"<html><title>Test Page</title></html>"
        )

        self.assertEqual(
            result["Web Server"], "TestServer"
        )

        self.assertEqual(
            result["Page Title"], "Test Page"
        )

    def test_missing_metadata(self):
        result = extract_metadata({}, b"<html></html>")

        self.assertEqual(
            result["Web Server"], "Not disclosed"
        )

        self.assertEqual(
            result["Backend Technology"], "Not disclosed"
        )


if __name__ == "__main__":
    unittest.main()
