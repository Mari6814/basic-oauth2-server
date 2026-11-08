"""OIDC integration test using Authlib as an independent consumer."""

import base64
import hashlib
import os
import secrets
from collections.abc import Generator
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from authlib.jose import JsonWebKey, JsonWebToken
from fastapi.testclient import TestClient
from jws_algorithms import AsymmetricAlgorithm

from basic_oauth2_server.config import ServerConfig, SigningKeys
from basic_oauth2_server.db import (
    ClientRepository,
    UserRepository,
    database,
    init_db,
)
from basic_oauth2_server.server import create_app

KEYS_DIR = Path(__file__).parent / "keys"


@pytest.fixture
def oidc_client(tmp_path: Path) -> Generator[TestClient, None, None]:
    """A server with an OIDC-enabled public client and a user."""
    os.environ["APP_KEY"] = "test-app-key-1234567890_padded!!"
    db_path = str(tmp_path / "oidc.db")
    init_db(db_path)
    with database.connect() as db:
        ClientRepository(db).create(
            client_id="oidc-app",
            algorithm=AsymmetricAlgorithm.RS256,
            scopes=["openid", "profile"],
            redirect_uris=["http://localhost/callback"],
            oidc=True,
            title="OIDC test app",
        )
        UserRepository(db).create("alice", "secret")
    config = ServerConfig(
        db_path=db_path,
        app_url="http://testserver",
        signing_keys=SigningKeys.from_values(
            rsa=f"main={KEYS_DIR / 'rsa-private.pem'}"
        ),
    )
    yield TestClient(create_app(config))
    database.reset()


def _basic(user: str, password: str) -> dict[str, str]:
    encoded = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {encoded}"}


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


def test_authlib_consumes_id_token(oidc_client: TestClient) -> None:
    """Authlib validates our ID token against the JWKS and userinfo works."""
    verifier, challenge = _pkce()
    response = oidc_client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": "oidc-app",
            "redirect_uri": "http://localhost/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "oidc-state",
            "scope": "openid profile",
            "nonce": "nonce-123",
        },
        headers=_basic("alice", "secret"),
    )
    assert response.status_code == 200, response.text
    consent = response.json()["consent_token"]

    response = oidc_client.post(
        "/authorize/confirm",
        data={"consent_token": consent},
        headers=_basic("alice", "secret"),
        follow_redirects=False,
    )
    assert response.status_code == 302
    location = response.headers["location"]
    assert parse_qs(urlparse(location).query)["state"] == ["oidc-state"]
    code = parse_qs(urlparse(location).query)["code"][0]

    response = oidc_client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "client_id": "oidc-app",
            "code": code,
            "redirect_uri": "http://localhost/callback",
            "code_verifier": verifier,
        },
    )
    assert response.status_code == 200, response.text
    tokens = response.json()
    id_token = tokens["id_token"]

    jwks = oidc_client.get("/.well-known/jwks.json").json()
    key_set = JsonWebKey.import_key_set(jwks)
    claims = JsonWebToken(["RS256"]).decode(id_token, key_set)
    assert claims["iss"] == "http://testserver"
    assert claims["aud"] == "oidc-app"
    assert claims["sub"] == "alice"
    assert claims["nonce"] == "nonce-123"
    assert "auth_time" in claims
    assert "at_hash" in claims

    response = oidc_client.get(
        "/oidc/userinfo",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert response.status_code == 200
    assert response.json()["sub"] == "alice"

    discovery = oidc_client.get("/.well-known/openid-configuration").json()
    assert discovery["issuer"] == "http://testserver"
    assert discovery["userinfo_endpoint"].endswith("/oidc/userinfo")
    assert "RS256" in discovery["id_token_signing_alg_values_supported"]
