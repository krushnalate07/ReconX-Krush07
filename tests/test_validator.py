import unittest

from utils.validator import validate_target


class TestTargetValidator(unittest.TestCase):

    def test_localhost(self):
        self.assertEqual(
            validate_target("http://localhost:8000"),
            "http://localhost:8000"
        )

    def test_ipv4_loopback(self):
        self.assertEqual(
            validate_target("http://127.0.0.1:8000"),
            "http://127.0.0.1:8000"
        )

    def test_ipv6_loopback(self):
        self.assertEqual(
            validate_target("http://[::1]:8000"),
            "http://[::1]:8000"
        )

    def test_https_target(self):
        self.assertEqual(
            validate_target("https://127.0.0.1:8443"),
            "https://127.0.0.1:8443"
        )

    def test_default_scheme(self):
        self.assertEqual(
            validate_target("localhost:8000"),
            "http://localhost:8000"
        )

    def test_whitespace(self):
        self.assertEqual(
            validate_target("  http://localhost:8000  "),
            "http://localhost:8000"
        )

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            validate_target("")

    def test_external_domain(self):
        with self.assertRaises(ValueError):
            validate_target("https://example.com")

    def test_external_ip(self):
        with self.assertRaises(ValueError):
            validate_target("http://192.0.2.1")

    def test_unsupported_protocol(self):
        with self.assertRaises(ValueError):
            validate_target("ftp://localhost")

    def test_url_credentials(self):
        with self.assertRaises(ValueError):
            validate_target(
                "http://user:password@localhost"
            )

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            validate_target("http://localhost:99999")

    def test_non_numeric_port(self):
        with self.assertRaises(ValueError):
            validate_target("http://localhost:abc")

    def test_missing_hostname(self):
        with self.assertRaises(ValueError):
            validate_target("http://")

    def test_malformed_ipv6(self):
        with self.assertRaises(ValueError):
            validate_target("http://[::1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
