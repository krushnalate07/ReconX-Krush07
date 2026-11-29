
from urllib.parse import urlsplit

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


def validate_target(target):
    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    if "://" not in target:
        target = "http://" + target

    parsed = urlsplit(target)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials are not allowed in URLs.")

    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(
            "Target is outside the authorized lab scope."
        )

    port = parsed.port

    return parsed.geturl()
