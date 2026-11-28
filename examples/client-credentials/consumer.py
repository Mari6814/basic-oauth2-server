"""Client-credentials example: obtain a token and introspect it."""

import os

import httpx

ISSUER = os.environ.get("ISSUER", "http://127.0.0.1:18080")
CLIENT_ID = os.environ.get("CLIENT_ID", "machine")
CLIENT_SECRET = os.environ.get("CLIENT_SECRET", "machine-secret")


def main() -> None:
    auth = (CLIENT_ID, CLIENT_SECRET)
    with httpx.Client(timeout=20) as client:
        token_response = client.post(
            f"{ISSUER}/oauth2/token",
            data={"grant_type": "client_credentials"},
            auth=auth,
        )
        token_response.raise_for_status()
        access_token = token_response.json()["access_token"]
        assert token_response.json()["token_type"] == "Bearer"

        introspection = client.post(
            f"{ISSUER}/oauth2/introspect",
            data={"token": access_token},
            auth=auth,
        )
        introspection.raise_for_status()
        claims = introspection.json()
        assert claims["active"] is True, claims
        assert claims["client_id"] == CLIENT_ID, claims
        assert claims["sub"] == CLIENT_ID, claims

        tampered = client.post(
            f"{ISSUER}/oauth2/introspect",
            data={"token": access_token + "x"},
            auth=auth,
        )
        tampered.raise_for_status()
        assert tampered.json()["active"] is False, tampered.json()

    print("client credentials example OK")


if __name__ == "__main__":
    main()
