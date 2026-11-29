import unittest

from modules.live_infrastructure import analyze_infrastructure
from modules.live_subdomains import analyze_subdomains


class TestLiveEvidence(unittest.TestCase):

    def test_proxy_evidence(self):
        result = analyze_infrastructure({
            "Via": "1.1 varnish",
            "Age": "0"
        })
        self.assertTrue(result["proxy_indicator"])
        self.assertTrue(result["cache_indicator"])

    def test_unknown_infrastructure(self):
        result = analyze_infrastructure({})
        self.assertEqual(result["waf"], "unknown")
        self.assertEqual(result["load_balancer"], "unknown")

    def test_no_false_verification(self):
        result = analyze_infrastructure({
            "Server": "TestServer",
            "Via": "proxy"
        })
        self.assertFalse(result["waf_verified"])
        self.assertFalse(result["load_balancer_verified"])

    def test_no_additional_requests(self):
        result = analyze_infrastructure({})
        self.assertEqual(
            result["additional_http_requests"], 0
        )

    def test_subdomain_deduplication(self):
        result = analyze_subdomains(
            "https://example.test",
            {
                "status": "success",
                "certificate_dns_names": [
                    "www.example.test",
                    "WWW.example.test.",
                    "*.example.test",
                    "other.test"
                ]
            }
        )
        self.assertEqual(
            result["candidates"], ["www.example.test"]
        )
        self.assertFalse(result["dns_verified"])

    def test_unavailable_certificate(self):
        result = analyze_subdomains(
            "https://example.test",
            {"status": "failed"}
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["candidate_count"], 0)


if __name__ == "__main__":
    unittest.main()
