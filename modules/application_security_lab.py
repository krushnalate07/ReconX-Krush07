import sqlite3
import html
import secrets
import hashlib
import hmac
import json


def test_sql_security():
    with sqlite3.connect(":memory:") as db:
        db.execute(
            "CREATE TABLE users (username TEXT)"
        )

        db.execute(
            "INSERT INTO users VALUES (?)",
            ("test_user",)
        )

        normal = db.execute(
            "SELECT username FROM users WHERE username = ?",
            ("test_user",)
        ).fetchall()

        special = db.execute(
            "SELECT username FROM users WHERE username = ?",
            ("O'Reilly",)
        ).fetchall()

        passed = (
            normal == [("test_user",)]
            and special == []
        )

    return {
        "category": "SQL Injection Prevention",
        "check": "Parameterized SQL queries",
        "passed": passed
    }


def test_xss_security():
    original = '<example> & "test"'
    encoded = html.escape(original, quote=True)

    passed = (
        "<" not in encoded
        and ">" not in encoded
        and html.unescape(encoded) == original
    )

    return {
        "category": "XSS Prevention",
        "check": "HTML output encoding",
        "passed": passed
    }


def test_authentication_security():
    salt = secrets.token_bytes(16)

    def derive(password):
        return hashlib.scrypt(
            password.encode(),
            salt=salt,
            n=32768,
            r=8,
            p=3,
            maxmem=64 * 1024 * 1024
        )

    stored = derive("local-test-password")

    correct = hmac.compare_digest(
        stored,
        derive("local-test-password")
    )

    incorrect = hmac.compare_digest(
        stored,
        derive("incorrect-password")
    )

    return {
        "category": "Authentication Security",
        "check": "Salted password hashing",
        "passed": correct and not incorrect
    }


def run_security_lab():
    results = [
        test_sql_security(),
        test_xss_security(),
        test_authentication_security()
    ]

    return {
        "mode": "Local Security Lab",
        "total_checks": len(results),
        "passed": sum(r["passed"] for r in results),
        "failed": sum(not r["passed"] for r in results),
        "results": results,
        "external_requests": 0
    }


if __name__ == "__main__":
    print(json.dumps(run_security_lab(), indent=4))
