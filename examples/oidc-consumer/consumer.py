"""Minimal OpenID Connect relying party used by the example integration test.

It performs discovery, the authorization-code + PKCE flow (including the
consent confirmation this server requires), validates the ID token with
Authlib against the JWKS, and calls userinfo.
"""

import base64
import hashlib
import os
import secrets
from urllib.parse import parse_qs, urlparse

import httpx
from authlib.jose import JsonWebKey, JsonWebToken

ISSUER = os.environ.get("ISSUER", "http://127.0.0.1:18080")
USERNAME = os.environ.get("USERNAME", "alice")
PASSWORD = os.environ.get("PASSWORD", "secret")
CLIENT_ID = os.environ.get("CLIENT_ID", "oidc-app")
REDIRECT_URI = os.environ.get("REDIRECT_URI", "http://127.0.0.1:9999/callback")
NONCE = secrets.token_urlsafe(16)


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


def main() -> None:
    verifier, challenge = pkce()
    with httpx.Client(timeout=20) as client:
        discovery = client.get(f"{ISSUER}/.well-known/openid-configuration").json()
        authorization = client.get(
            discovery["authorization_endpoint"],
            params={
                "response_type": "code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "example-state",
                "scope": "openid profile",
                "nonce": NONCE,
            },
            auth=(USERNAME, PASSWORD),
        )
        authorization.raise_for_status()
        consent = authorization.json()["consent_token"]

        confirmation = client.post(
            f"{ISSUER}/authorize/confirm",
            data={"token": consent},
            auth=(USERNAME, PASSWORD),
            follow_redirects=False,
        )
        if confirmation.status_code not in (302, 303):
            confirmation.raise_for_status()
        location = confirmation.headers["location"]
        query = parse_qs(urlparse(location).query)
        assert query["state"] == ["example-state"], query
        code = query["code"][0]

        tokens = client.post(
            discovery["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
        )
        tokens.raise_for_status()
        token_response = tokens.json()

        jwks = client.get(discovery["jwks_uri"]).json()
        claims = JsonWebToken(["RS256"]).decode(
            token_response["id_token"], JsonWebKey.import_key_set(jwks)
        )
        assert claims["iss"] == ISSUER, claims
        assert claims["aud"] == CLIENT_ID, claims
        assert claims["sub"] == USERNAME, claims
        assert claims["nonce"] == NONCE, claims

        userinfo = client.get(
            discovery["userinfo_endpoint"],
            headers={"Authorization": f"Bearer {token_response['access_token']}"},
        )
        userinfo.raise_for_status()
        assert userinfo.json()["sub"] == USERNAME, userinfo.json()

    print("OIDC consumer OK")


if __name__ == "__main__":
    main()
