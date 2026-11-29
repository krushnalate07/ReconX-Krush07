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
