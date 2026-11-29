import unittest
import requests

from unittest.mock import patch

from utils.http_client import (
    SecureSession,
    create_session,
    certificate_path,
    DEFAULT_TIMEOUT,
    LAB_CERT
)


LOCAL_HTTP = "http://127.0.0.1:8000"
LOCAL_HTTPS = "https://127.0.0.1:8443"


class TestHTTPClient(unittest.TestCase):

    def test_secure_session_type(self):
        with create_session(LOCAL_HTTP) as session:
            self.assertIsInstance(session, SecureSession)

    def test_session_target(self):
        with create_session(LOCAL_HTTP) as session:
            self.assertEqual(session.target, LOCAL_HTTP)

    def test_environment_disabled(self):
        with create_session(LOCAL_HTTP) as session:
            self.assertFalse(session.trust_env)

    def test_empty_proxies(self):
        with create_session(LOCAL_HTTP) as session:
            self.assertEqual(session.proxies, {})

    def test_external_session_blocked(self):
        with self.assertRaises(ValueError):
            create_session("https://example.com")

    def test_external_request_blocked(self):
        with create_session(LOCAL_HTTP) as session:
            with patch.object(requests.Session, "request") as mock:
                with self.assertRaises(ValueError):
                    session.get("https://example.com")

                mock.assert_not_called()

    def test_external_prepared_request_blocked(self):
        with create_session(LOCAL_HTTP) as session:
            request = requests.Request(
                "GET", "https://example.com"
            ).prepare()

            with patch.object(requests.Session, "send") as mock:
                with self.assertRaises(ValueError):
                    session.send(request)

                mock.assert_not_called()

    def test_http_certificate_setting(self):
        self.assertIs(
            certificate_path(LOCAL_HTTP),
            True
        )

    @patch("utils.http_client.Path.is_file",
           return_value=True)
    def test_local_certificate(self, mock_file):
        self.assertEqual(
            certificate_path(LOCAL_HTTPS),
            str(LAB_CERT)
        )

    @patch("utils.http_client.Path.is_file",
           return_value=False)
    def test_missing_certificate(self, mock_file):
        self.assertIs(
            certificate_path(LOCAL_HTTPS),
            True
        )

    def test_default_timeout(self):
        with create_session(LOCAL_HTTP) as session:
            with patch.object(requests.Session, "request") as mock:
                session.get(LOCAL_HTTP)

                self.assertEqual(
                    mock.call_args.kwargs["timeout"],
                    DEFAULT_TIMEOUT
                )

    def test_custom_timeout(self):
        with create_session(LOCAL_HTTP) as session:
            with patch.object(requests.Session, "request") as mock:
                session.get(LOCAL_HTTP, timeout=5)

                self.assertEqual(
                    mock.call_args.kwargs["timeout"],
                    5
                )

    def test_redirects_disabled(self):
        with create_session(LOCAL_HTTP) as session:
            with patch.object(requests.Session, "request") as mock:
                session.get(
                    LOCAL_HTTP,
                    allow_redirects=True
                )

                self.assertFalse(
                    mock.call_args.kwargs["allow_redirects"]
                )

    def test_tls_verification_enforced(self):
        with create_session(LOCAL_HTTPS) as session:
            with patch.object(requests.Session, "request") as mock:
                session.get(
                    LOCAL_HTTPS,
                    verify=False
                )

                self.assertEqual(
                    mock.call_args.kwargs["verify"],
                    certificate_path(LOCAL_HTTPS)
                )

    def test_proxy_override_blocked(self):
        with create_session(LOCAL_HTTP) as session:
            with patch.object(requests.Session, "request") as mock:
                session.get(
                    LOCAL_HTTP,
                    proxies={
                        "http": "http://127.0.0.1:9999"
                    }
                )

                self.assertEqual(
                    mock.call_args.kwargs["proxies"],
                    {}
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
