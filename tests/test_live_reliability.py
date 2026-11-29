import unittest
from unittest.mock import MagicMock, patch

import requests
from requests.structures import CaseInsensitiveDict

from modules.live_recon import analyze_http, safe_module
from modules.live_page_metadata import extract_page_metadata


class LiveReliabilityTests(unittest.TestCase):

    @patch("modules.live_recon.requests.Session")
    def test_http_responses(self, session):
        client = session.return_value.__enter__.return_value

        for status in (200, 301, 403, 503):
            with self.subTest(status=status):
                response = MagicMock()
                response.status_code = status
                response.headers = CaseInsensitiveDict({
                    "Content-Type": "text/html",
                    "Server": "TestServer",
                    "Via": "1.1 test-proxy"
                })
                response.raw.read.return_value = (
                    b"<html><title>Test</title></html>"
                )

                client.get.return_value.__enter__.return_value = response

                result = analyze_http("https://example.test")

                self.assertEqual(result["http_status"], status)
                self.assertEqual(len(result["security_headers"]), 8)
                self.assertEqual(result["page_assessed"], status == 200)
                self.assertEqual(
                    result["status"],
                    "success" if status == 200 else "partial"
                )
                self.assertTrue(
                    result["infrastructure"]["indicators"]
                    ["proxy_header_observed"]
                )

    @patch("modules.live_recon.requests.Session")
    def test_timeout(self, session):
        client = session.return_value.__enter__.return_value
        client.get.side_effect = requests.Timeout("Test timeout")

        result = analyze_http("https://example.test")
        self.assertEqual(result["status"], "failed")

    def check_failed_http(self, error, expected_type):
        from modules.security_assessment import assess_security

        with patch("modules.live_recon.requests.Session") as session:
            client = session.return_value.__enter__.return_value
            client.get.side_effect = error

            result = analyze_http("https://example.test")

            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["error_type"], expected_type)
            self.assertIsNone(result["http_status"])
            self.assertEqual(len(result["security_headers"]), 8)
            self.assertEqual(result["header_counts"]["not_assessed"], 8)
            self.assertEqual(result["header_counts"]["missing"], 0)
            self.assertEqual(result["recommendations"], [])

            for item in result["security_headers"]:
                self.assertEqual(item["status"], "not_assessed")
                self.assertIsNone(item["value"])

            assessment = assess_security(result)
            self.assertFalse(assessment["http_assessed"])
            self.assertEqual(assessment["finding_count"], 0)
            client.get.assert_called_once()

    def test_connection_error_reporting(self):
        self.check_failed_http(
            requests.exceptions.ConnectionError("Remote disconnected"),
            "connection_error"
        )

    def test_tls_error_reporting(self):
        self.check_failed_http(
            requests.exceptions.SSLError("Certificate verification failed"),
            "tls_error"
        )

    def test_timeout_reporting(self):
        self.check_failed_http(
            requests.exceptions.Timeout("Timeout"),
            "timeout"
        )

    def test_unexpected_error_reporting(self):
        self.check_failed_http(
            RuntimeError("Unexpected analysis failure"),
            "analysis_error"
        )

    def test_module_failure(self):
        module = MagicMock(side_effect=RuntimeError("Test failure"))
        result = safe_module(module, "https://example.test")
        self.assertEqual(result["status"], "failed")

    def test_page_metadata(self):
        result = extract_page_metadata(
            '<html lang="en">'
            '<script src="app.js"></script>'
            '<script src="app.js"></script>'
            '</html>'
        )
        self.assertEqual(result["language"], "en")
        self.assertEqual(result["unique_script_references"], 1)


if __name__ == "__main__":
    unittest.main()
