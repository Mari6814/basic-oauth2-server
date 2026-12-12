"""Tests for the HTML consent flow, sessions, CSRF and skip-consent clients."""

import base64
import hashlib
import os
import re
import secrets
from collections.abc import Generator
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from jws_algorithms import SymmetricAlgorithm

from basic_oauth2_server.config import ServerConfig, SigningKeys
from basic_oauth2_server.db import (
    ClientRepository,
    UserRepository,
    database,
    init_db,
)
from basic_oauth2_server.rate_limiter import RateLimiter
from basic_oauth2_server.server import create_app
from basic_oauth2_server.templates import render

REDIRECT = "http://localhost/callback"
HS_KEY = "dev=base64:dGVzdC1zaWduaW5nLXNlY3JldC0xMjM0NTY3ODkwMDE="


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


def _hidden(html: str, name: str) -> str:
    match = re.search(rf'name="{name}" value="([^"]*)"', html)
    assert match is not None, f"missing {name}"
    return match.group(1)


@pytest.fixture
def client(tmp_path: Path) -> Generator[TestClient, None, None]:
    os.environ["APP_KEY"] = "test-app-key-1234567890_padded!!"
    db_path = str(tmp_path / "test.db")
    init_db(db_path)
    with database.connect() as db:
        ClientRepository(db).create(
            client_id="app",
            client_secret=b"secret",
            algorithm=SymmetricAlgorithm.HS256,
            scopes=["read"],
            redirect_uris=[REDIRECT],
        )
        UserRepository(db).create("alice", "secret")
    config = ServerConfig(
        db_path=db_path,
        app_url="http://testserver",
        signing_keys=SigningKeys.from_values(hs256=HS_KEY),
    )
    yield TestClient(create_app(config))
    database.reset()


def _authorize_params() -> tuple[dict[str, str], str]:
    verifier, challenge = _pkce()
    return (
        {
            "response_type": "code",
            "client_id": "app",
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "html-state",
            "scope": "read",
        },
        verifier,
    )


def test_html_consent_flow(client: TestClient) -> None:
    params, verifier = _authorize_params()
    response = client.get(
        "/authorize",
        params=params,
        headers={**_basic("alice", "secret"), "Accept": "text/html"},
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/html")
    cookie = response.cookies.get("oauth_session")
    assert cookie is not None
    csrf = _hidden(response.text, "csrf_token")
    consent = _hidden(response.text, "consent_token")
    # The page explains what is being consented to: user, app and scopes.
    assert "Signed in as <strong>alice</strong>" in response.text
    assert (
        "The application <strong>app</strong> (<code>app</code>) is asking to "
        "use your account with the scope <code>read</code>."
    ) in response.text
    assert (
        "If you approve, you will be redirected to <code>http://localhost/callback</code>."
        in response.text
    )
    assert "credentials stay with" not in response.text
    assert '<a href="/logout">' in response.text
    # Encrypted cookie must not leak the CSRF token or the username.
    assert csrf not in cookie
    assert "alice" not in cookie

    approved = client.post(
        "/authorize/consent",
        data={
            "csrf_token": csrf,
            "consent_token": consent,
            "decision": "approve",
        },
        headers=_basic("alice", "secret"),
        cookies={"oauth_session": cookie},
        follow_redirects=False,
    )
    assert approved.status_code == 302, approved.text
    query = parse_qs(urlparse(approved.headers["location"]).query)
    assert query["state"] == ["html-state"]
    code = query["code"][0]

    token = client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "client_id": "app",
            "client_secret": "secret",
            "code": code,
            "redirect_uri": REDIRECT,
            "code_verifier": verifier,
        },
    )
    assert token.status_code == 200, token.text

    rejected = client.post(
        "/authorize/consent",
        data={
            "csrf_token": "wrong",
            "consent_token": consent,
            "decision": "approve",
        },
        headers=_basic("alice", "secret"),
        cookies={"oauth_session": cookie},
        follow_redirects=False,
    )
    assert rejected.status_code == 403


def test_skip_consent_client_redirects(client: TestClient) -> None:
    with database.connect() as db:
        ClientRepository(db).create(
            client_id="first-party",
            client_secret=b"secret",
            algorithm=SymmetricAlgorithm.HS256,
            redirect_uris=["http://localhost/first"],
            scopes=["read"],
            skip_consent=True,
        )
    params, verifier = _authorize_params()
    params["client_id"] = "first-party"
    params["redirect_uri"] = "http://localhost/first"
    response = client.get(
        "/authorize",
        params=params,
        headers=_basic("alice", "secret"),
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["state"] == ["html-state"]
    code = query["code"][0]

    token = client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "client_id": "first-party",
            "client_secret": "secret",
            "code": code,
            "redirect_uri": "http://localhost/first",
            "code_verifier": verifier,
        },
    )
    assert token.status_code == 200, token.text


def test_login_attempts_are_rate_limited(client: TestClient) -> None:
    client.app.state.login_limiter = RateLimiter(requests_per_minute=2)
    params, _ = _authorize_params()
    statuses = [
        client.get(
            "/authorize",
            params=params,
            headers=_basic("alice", "wrong"),
        ).status_code
        for _ in range(3)
    ]
    assert statuses[-1] == 429


def test_consent_denied_redirects_with_access_denied(client: TestClient) -> None:
    params, _ = _authorize_params()
    response = client.get(
        "/authorize",
        params=params,
        headers={**_basic("alice", "secret"), "Accept": "text/html"},
    )
    cookie = response.cookies.get("oauth_session")
    csrf = _hidden(response.text, "csrf_token")
    consent = _hidden(response.text, "consent_token")

    denied = client.post(
        "/authorize/consent",
        data={"csrf_token": csrf, "consent_token": consent, "decision": "deny"},
        headers=_basic("alice", "secret"),
        cookies={"oauth_session": cookie},
        follow_redirects=False,
    )
    assert denied.status_code == 302, denied.text
    query = parse_qs(urlparse(denied.headers["location"]).query)
    assert query["error"] == ["access_denied"]
    assert query["state"] == ["html-state"]
    assert "code" not in query


def test_consent_endpoint_requires_valid_credentials(client: TestClient) -> None:
    payload = {"csrf_token": "x", "consent_token": "y", "decision": "approve"}
    response = client.post("/authorize/consent", data=payload)
    assert response.status_code == 401
    response = client.post(
        "/authorize/consent", data=payload, headers=_basic("alice", "wrong")
    )
    assert response.status_code == 401


def test_consent_session_user_mismatch_is_rejected(client: TestClient) -> None:
    """A session bound to alice cannot be used with bob's credentials."""
    with database.connect() as db:
        UserRepository(db).create("bob", "secret")
    params, _ = _authorize_params()
    response = client.get(
        "/authorize",
        params=params,
        headers={**_basic("alice", "secret"), "Accept": "text/html"},
    )
    cookie = response.cookies.get("oauth_session")
    csrf = _hidden(response.text, "csrf_token")
    consent = _hidden(response.text, "consent_token")

    response = client.post(
        "/authorize/consent",
        data={"csrf_token": csrf, "consent_token": consent, "decision": "approve"},
        headers=_basic("bob", "secret"),
        cookies={"oauth_session": cookie},
        follow_redirects=False,
    )
    assert response.status_code == 403
    assert "Session user mismatch" in response.text


def test_consent_token_user_mismatch_is_rejected(client: TestClient) -> None:
    """Bob's valid session cannot approve alice's consent token."""
    with database.connect() as db:
        UserRepository(db).create("bob", "secret")
    params, _ = _authorize_params()
    alice_page = client.get(
        "/authorize",
        params=params,
        headers={**_basic("alice", "secret"), "Accept": "text/html"},
    )
    alice_consent = _hidden(alice_page.text, "consent_token")
    bob_page = client.get(
        "/authorize",
        params=params,
        headers={**_basic("bob", "secret"), "Accept": "text/html"},
    )
    bob_cookie = bob_page.cookies.get("oauth_session")
    bob_csrf = _hidden(bob_page.text, "csrf_token")

    response = client.post(
        "/authorize/consent",
        data={
            "csrf_token": bob_csrf,
            "consent_token": alice_consent,
            "decision": "approve",
        },
        headers=_basic("bob", "secret"),
        cookies={"oauth_session": bob_cookie},
        follow_redirects=False,
    )
    assert response.status_code == 403
    assert "Consent user mismatch" in response.text


def test_unknown_template_raises() -> None:
    with pytest.raises(ValueError, match="Unknown template"):
        render("nope")


def test_index_page_and_logout(client: TestClient) -> None:
    """GET / shows who you are; GET /logout marks the browser signed out."""
    anonymous = client.get("/")
    assert anonymous.status_code == 401
    assert anonymous.headers["www-authenticate"].startswith("Basic")

    index = client.get("/", headers=_basic("alice", "secret"))
    assert index.status_code == 200, index.text
    assert "logged in as alice" in index.text
    assert '<a href="/logout">' in index.text

    logout = client.get("/logout", headers=_basic("alice", "secret"))
    assert logout.status_code == 200, logout.text
    assert "Signed out" in logout.text
    cookies = logout.headers.get_list("set-cookie")
    assert any("Max-Age=0" in value for value in cookies)
    assert any("logged_out=1" in value for value in cookies)

    # The browser still sends Basic credentials, but the marker keeps the
    # index page signed out until the user explicitly signs in again.
    after_logout = client.get("/", headers=_basic("alice", "secret"))
    assert after_logout.status_code == 200
    assert "Signed out" in after_logout.text

    signin = client.get("/signin", headers=_basic("alice", "secret"), follow_redirects=False)
    assert signin.status_code == 303

    assert client.get("/", headers=_basic("alice", "wrong")).status_code == 401
    # Logout itself never requires valid credentials.
    assert client.get("/logout", headers=_basic("alice", "wrong")).status_code == 200
