import json
import requests
import uuid

LAB_URL = "http://127.0.0.1:3000"

def assess_authentication():
    email = f"reconx-{uuid.uuid4().hex}@example.invalid"

    with requests.Session() as session:
        session.trust_env = False

        response = session.post(
            LAB_URL + "/rest/user/login",
            json={
                "email": email,
                "password": "Dummy-Test-Password"
            },
            timeout=10,
            allow_redirects=False
        )

        rejected = response.status_code in (401, 403)

        return {
            "target": LAB_URL,
            "test": "Invalid credentials rejection",
            "http_status": response.status_code,
            "status": "passed" if rejected else "review_required",
            "invalid_credentials_rejected": rejected,
            "login_attempts": 1,
            "brute_force_performed": False,
            "confirmed_vulnerability": False
        }

if __name__ == "__main__":
    try:
        print(json.dumps(
            assess_authentication(),
            indent=4
        ))
    except requests.RequestException as error:
        raise SystemExit(str(error))
