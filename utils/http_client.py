import requests

from pathlib import Path
from urllib.parse import urlsplit

from utils.validator import validate_target


LAB_CERT = Path("/tmp/reconx-lab/cert.pem")

DEFAULT_TIMEOUT = 10


def certificate_path(target):

    target = validate_target(target)

    if urlsplit(target).scheme == "https":

        if LAB_CERT.is_file():
            return str(LAB_CERT)

    return True


class SecureSession(requests.Session):

    def __init__(self, target):

        super().__init__()

        self.target = validate_target(target)

        self.trust_env = False

        self.verify = certificate_path(self.target)

        self.proxies.clear()

    def request(self, method, url, **kwargs):

        url = validate_target(url)

        if kwargs.get("timeout") is None:
            kwargs["timeout"] = DEFAULT_TIMEOUT

        kwargs["allow_redirects"] = False

        kwargs["verify"] = certificate_path(url)

        kwargs["proxies"] = {}

        return super().request(
            method,
            url,
            **kwargs
        )

    def send(self, request, **kwargs):

        validate_target(request.url)

        if kwargs.get("timeout") is None:
            kwargs["timeout"] = DEFAULT_TIMEOUT

        kwargs["allow_redirects"] = False

        kwargs["verify"] = certificate_path(
            request.url
        )

        kwargs["proxies"] = {}

        return super().send(
            request,
            **kwargs
        )


def create_session(target):

    return SecureSession(target)
