import unittest
import json

from modules.cookie_security import assess_cookies


class TestCookieSecurity(unittest.TestCase):

    def test_secure_cookie(self):
        result = assess_cookies([
            "session=test; Secure; HttpOnly; SameSite=Lax"
        ])
        self.assertEqual(result["review_count"], 0)

    def test_insecure_cookie(self):
        result = assess_cookies(["session=test"])
        self.assertEqual(result["review_count"], 1)
        self.assertEqual(
            len(result["cookies"][0]["observations"]), 3
        )

    def test_samesite_none(self):
        result = assess_cookies([
            "session=test; SameSite=None"
        ])
        self.assertIn(
            "SameSite=None without Secure",
            result["cookies"][0]["observations"]
        )

    def test_secret_privacy(self):
        result = assess_cookies([
            "session=private_test_token_123; Secure"
        ])
        self.assertNotIn(
            "private_test_token_123",
            json.dumps(result)
        )

    def test_duplicate_removal(self):
        result = assess_cookies([
            "session=test; Secure",
            "session=test; Secure"
        ])
        self.assertEqual(result["cookie_count"], 1)

    def test_no_cookies(self):
        result = assess_cookies([])
        self.assertEqual(result["status"], "not_observed")


if __name__ == "__main__":
    unittest.main()
