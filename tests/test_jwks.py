"""Tests for the JWKS endpoint and jwks module."""

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from fastapi.testclient import TestClient

from basic_oauth2_server.config import ServerConfig, SigningKeys
from basic_oauth2_server.db import database, init_db
from basic_oauth2_server.jwks import build_jwks
from basic_oauth2_server.server import create_app


def _pem(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey,
) -> str:
    """Serialize a private key to a PEM string."""
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def _config(**keys: str) -> ServerConfig:
    return ServerConfig(signing_keys=SigningKeys.from_values(**keys))


@pytest.fixture
def temp_db(tmp_path: Path) -> Generator[str, None, None]:
    """Create a temporary database for testing."""
    db_path = tmp_path / "test_oauth.db"
    os.environ["APP_KEY"] = "test-app-key-1234567890_padded!!"
    init_db(str(db_path))
    yield str(db_path)
    database.reset()


@pytest.fixture
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def ec_p256_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def ec_p384_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP384R1())


@pytest.fixture
def ec_p521_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP521R1())


@pytest.fixture
def eddsa_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


class TestBuildJwks:
    def test_no_keys_configured(self) -> None:
        assert build_jwks(ServerConfig()) == {"keys": []}

    def test_rsa_key(self, rsa_key: rsa.RSAPrivateKey) -> None:
        result = build_jwks(_config(rsa=f"my-rsa-key={_pem(rsa_key)}"))
        assert len(result["keys"]) == 1
        jwk = result["keys"][0]
        assert jwk["kty"] == "RSA"
        assert jwk["use"] == "sig"
        assert "alg" not in jwk
        assert "n" in jwk
        assert "e" in jwk
        assert jwk["kid"] == "my-rsa-key"

    def test_ec_p256_key(self, ec_p256_key: ec.EllipticCurvePrivateKey) -> None:
        result = build_jwks(_config(ec_p256=f"p256={_pem(ec_p256_key)}"))
        jwk = result["keys"][0]
        assert jwk["kty"] == "EC"
        assert jwk["crv"] == "P-256"
        assert jwk["alg"] == "ES256"
        assert jwk["kid"] == "p256"
        assert "x" in jwk
        assert "y" in jwk

    def test_ec_p384_key(self, ec_p384_key: ec.EllipticCurvePrivateKey) -> None:
        result = build_jwks(_config(ec_p384=f"p384={_pem(ec_p384_key)}"))
        jwk = result["keys"][0]
        assert jwk["crv"] == "P-384"
        assert jwk["alg"] == "ES384"

    def test_ec_p521_key(self, ec_p521_key: ec.EllipticCurvePrivateKey) -> None:
        result = build_jwks(_config(ec_p521=f"p521={_pem(ec_p521_key)}"))
        jwk = result["keys"][0]
        assert jwk["crv"] == "P-521"
        assert jwk["alg"] == "ES512"

    def test_eddsa_key(self, eddsa_key: ed25519.Ed25519PrivateKey) -> None:
        result = build_jwks(_config(eddsa=f"ed={_pem(eddsa_key)}"))
        jwk = result["keys"][0]
        assert jwk["kty"] == "OKP"
        assert jwk["crv"] == "Ed25519"
        assert jwk["alg"] == "EdDSA"
        assert "x" in jwk

    def test_multiple_keys(
        self,
        rsa_key: rsa.RSAPrivateKey,
        ec_p256_key: ec.EllipticCurvePrivateKey,
        eddsa_key: ed25519.Ed25519PrivateKey,
    ) -> None:
        config = _config(
            rsa=f"rsa-1={_pem(rsa_key)},rsa-2={_pem(rsa_key)}",
            ec_p256=f"ec-1={_pem(ec_p256_key)}",
            eddsa=f"eddsa-1={_pem(eddsa_key)}",
        )
        result = build_jwks(config)
        assert len(result["keys"]) == 4
        assert {k["kty"] for k in result["keys"]} == {"RSA", "EC", "OKP"}
        assert {k["kid"] for k in result["keys"]} == {
            "rsa-1",
            "rsa-2",
            "ec-1",
            "eddsa-1",
        }

    def test_invalid_key_raises(self) -> None:
        config = _config(rsa="id=base64:bm90LWEtdmFsaWQtcGVt")
        with pytest.raises(Exception):
            build_jwks(config)


class TestJwksEndpoint:
    """Tests for the /.well-known/jwks.json endpoint."""

    def test_empty_jwks(self, temp_db: str) -> None:
        app = create_app(ServerConfig(db_path=temp_db))
        response = TestClient(app).get("/.well-known/jwks.json")
        assert response.status_code == 200
        assert response.json() == {"keys": []}
        assert response.headers["content-type"] == "application/json"

    def test_jwks_with_rsa_key(self, temp_db: str, rsa_key: rsa.RSAPrivateKey) -> None:
        config = ServerConfig(
            db_path=temp_db,
            signing_keys=SigningKeys.from_values(rsa=f"test-rsa={_pem(rsa_key)}"),
        )
        response = TestClient(create_app(config)).get("/.well-known/jwks.json")
        assert response.status_code == 200
        data = response.json()
        assert len(data["keys"]) == 1
        assert data["keys"][0]["kid"] == "test-rsa"
        assert data["keys"][0]["kty"] == "RSA"
        assert "alg" not in data["keys"][0]

    def test_jwks_with_multiple_keys(
        self,
        temp_db: str,
        rsa_key: rsa.RSAPrivateKey,
        ec_p256_key: ec.EllipticCurvePrivateKey,
    ) -> None:
        config = ServerConfig(
            db_path=temp_db,
            signing_keys=SigningKeys.from_values(
                rsa=f"rsa={_pem(rsa_key)}", ec_p256=f"ec={_pem(ec_p256_key)}"
            ),
        )
        response = TestClient(create_app(config)).get("/.well-known/jwks.json")
        assert response.status_code == 200
        assert len(response.json()["keys"]) == 2
