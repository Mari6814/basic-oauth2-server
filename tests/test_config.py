"""Tests for configuration management."""

import base64
import os
from pathlib import Path

import pytest
from jws_algorithms import AsymmetricAlgorithm, SymmetricAlgorithm
from pytest import MonkeyPatch

from basic_oauth2_server.config import (
    ServerConfig,
    SigningKeys,
    ensure_app_key,
    get_app_key,
)


class TestSigningKeys:
    """Tests for server-level signing keys."""

    def test_parses_multiple_key_entries(self) -> None:
        keys = SigningKeys.from_values(rsa="id1=base64:aGVsbG8=,id2=hex:00ff")
        material = keys.get(AsymmetricAlgorithm.RS256)
        assert material is not None
        assert material.id == "id1"
        assert material.value == b"hello"
        assert [key.id for key in keys.rsa] == ["id1", "id2"]

    def test_lookup_by_algorithm_family(self) -> None:
        keys = SigningKeys.from_values(
            hs256="h=base64:aGVsbG8=",
            ec_p256="p=base64:cA==",
            ec_p521="q=base64:cQ==",
            eddsa="e=base64:ZQ==",
        )
        assert keys.get(SymmetricAlgorithm.HS256).id == "h"
        assert keys.get(AsymmetricAlgorithm.ES256).id == "p"
        assert keys.get(AsymmetricAlgorithm.ES512).id == "q"
        assert keys.get(AsymmetricAlgorithm.EdDSA).id == "e"

    def test_rsa_algorithms_share_keys(self) -> None:
        config = ServerConfig(signing_keys=SigningKeys.from_values(rsa="r=base64:a2V5"))
        for algorithm in (AsymmetricAlgorithm.RS256, AsymmetricAlgorithm.PS512):
            assert config.load_private_key(algorithm) == (b"key", "r")

    def test_missing_key_raises(self) -> None:
        with pytest.raises(ValueError, match="No private key configured"):
            ServerConfig().load_private_key(AsymmetricAlgorithm.RS256)

    def test_key_from_file(self, tmp_path: Path) -> None:
        key_file = tmp_path / "key.pem"
        key_file.write_bytes(b"file-key")
        config = ServerConfig(
            signing_keys=SigningKeys.from_values(rsa=f"id={key_file}")
        )
        assert config.load_private_key(AsymmetricAlgorithm.RS256) == (
            b"file-key",
            "id",
        )

    def test_key_from_file_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            SigningKeys.from_values(rsa=f"id={tmp_path / 'missing'}")

    def test_duplicate_id_rejected(self) -> None:
        with pytest.raises(ValueError, match="Duplicate"):
            SigningKeys.from_values(rsa="a=base64:MQ==,a=base64:Mg==")

    def test_bare_value_uses_default_id(self, tmp_path: Path) -> None:
        key_file = tmp_path / "key.pem"
        key_file.write_bytes(b"key")
        keys = SigningKeys.from_values(rsa=str(key_file))
        material = keys.get(AsymmetricAlgorithm.RS256)
        assert material is not None
        assert material.id == "default"
        assert material.value == b"key"

    def test_entries_only_include_asymmetric_keys(self) -> None:
        keys = SigningKeys.from_values(hs256="h=base64:aGVsbG8=", rsa="r=base64:a2V5")
        entries = keys.entries()
        assert len(entries) == 1
        algorithm, material = entries[0]
        assert algorithm == AsymmetricAlgorithm.RS256
        assert material.id == "r"


class TestServerConfigFromEnv:
    def test_defaults_when_no_env_vars(self, monkeypatch: MonkeyPatch) -> None:
        """from_env returns defaults when no relevant env vars are set."""
        for var in (
            "OAUTH_HOST",
            "OAUTH_PORT",
            "OAUTH_DB_PATH",
            "APP_URL",
            "OAUTH_RSA_KEYS",
            "OAUTH_EC_P256_KEYS",
            "OAUTH_EC_P384_KEYS",
            "OAUTH_EC_P521_KEYS",
            "OAUTH_EDDSA_KEYS",
            "OAUTH_HS256_SIGNING_SECRETS",
            "OAUTH_HS384_SIGNING_SECRETS",
            "OAUTH_HS512_SIGNING_SECRETS",
            "OAUTH_TOKEN_EXPIRES_IN",
            "OAUTH_TRUST_ALL_PROXIES",
        ):
            monkeypatch.delenv(var, raising=False)
        config = ServerConfig.from_env()
        assert config.host == "127.0.0.1"
        assert config.port == 8080
        assert config.db_path == ""
        assert config.app_url == "http://localhost:8080"
        assert config.token_expires_in == 3600
        assert config.trust_all_proxies is False
        assert config.signing_keys.get(AsymmetricAlgorithm.RS256) is None

    def test_reads_env_vars(self, monkeypatch: MonkeyPatch) -> None:
        """from_env picks up configured environment variables."""
        monkeypatch.setenv("OAUTH_HOST", "0.0.0.0")
        monkeypatch.setenv("OAUTH_PORT", "9000")
        monkeypatch.setenv("OAUTH_DB_PATH", "/workspace/mydb.db")
        monkeypatch.setenv("APP_URL", "https://auth.example.com")
        monkeypatch.setenv("OAUTH_RSA_KEYS", "my-id=base64:aGVsbG8=")
        monkeypatch.setenv("OAUTH_TOKEN_EXPIRES_IN", "7200")
        monkeypatch.setenv("OAUTH_TRUST_ALL_PROXIES", "true")
        config = ServerConfig.from_env()
        assert config.host == "0.0.0.0"
        assert config.port == 9000
        assert config.db_path == "/workspace/mydb.db"
        assert config.app_url == "https://auth.example.com"
        assert config.token_expires_in == 7200
        assert config.trust_all_proxies is True
        material = config.signing_keys.get(AsymmetricAlgorithm.RS256)
        assert material is not None
        assert material.id == "my-id"

    def test_rejects_non_absolute_app_url(self, monkeypatch: MonkeyPatch) -> None:
        """from_env rejects APP_URL values that are not absolute URIs."""
        monkeypatch.setenv("APP_URL", "/relative/path")
        with pytest.raises(ValueError, match="absolute URI"):
            ServerConfig.from_env()

    @pytest.mark.parametrize(
        "app_url",
        [
            "https://auth.example.com",
            "http://localhost:8080",
            "https://example.com/oauth2",
        ],
    )
    def test_accepts_absolute_app_url(self, app_url: str) -> None:
        """Direct construction accepts valid absolute URLs."""
        config = ServerConfig(app_url=app_url)
        assert config.app_url == app_url

    @pytest.mark.parametrize(
        "app_url",
        ["", " ", "https://example.com ", "example.com", "/oauth"],
    )
    def test_rejects_invalid_app_url(self, app_url: str) -> None:
        """Direct construction rejects malformed or non-absolute URIs."""
        with pytest.raises(ValueError, match="app_url"):
            ServerConfig(app_url=app_url)

    def test_rejects_none_app_url(self) -> None:
        """Runtime None must not be accepted for app_url."""
        with pytest.raises(ValueError, match="app_url"):
            ServerConfig(app_url=None)  # type: ignore[arg-type]


class TestEnsureAppKey:
    def test_does_nothing_when_app_key_already_set(
        self, monkeypatch: MonkeyPatch
    ) -> None:
        monkeypatch.setenv("APP_KEY", "existing-key")
        ensure_app_key()
        assert os.environ["APP_KEY"] == "existing-key"

    def test_generates_and_prints_key_when_absent(
        self,
        monkeypatch: MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
    ) -> None:
        monkeypatch.delenv("APP_KEY", raising=False)
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        ensure_app_key()
        key = os.environ.get("APP_KEY")
        assert key is not None
        assert key.startswith("base64:")
        captured = capsys.readouterr()
        assert f"APP_KEY={key}" in captured.out
        assert "WARNING" in captured.err
        key_file = tmp_path / "basic-oauth2-server-py" / "app.key"
        assert key_file.read_text() == key
        assert key_file.stat().st_mode & 0o777 == 0o600

        # A second call reuses the persisted key without printing again.
        monkeypatch.delenv("APP_KEY")
        ensure_app_key()
        assert os.environ["APP_KEY"] == key
        assert capsys.readouterr().out == ""


class TestGetAppKey:
    def test_raises_when_not_set(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.delenv("APP_KEY", raising=False)
        with pytest.raises(ValueError, match="APP_KEY"):
            get_app_key()

    def test_returns_raw_utf8_value(self, monkeypatch: MonkeyPatch) -> None:
        """Raw APP_KEY values are encoded as UTF-8 bytes."""
        monkeypatch.setenv("APP_KEY", "not!!!base64_but_long_enough!!!!")
        key = get_app_key()
        assert key == b"not!!!base64_but_long_enough!!!!"

    def test_decodes_base64_prefixed_value(self, monkeypatch: MonkeyPatch) -> None:
        """APP_KEY values with a base64: prefix are base64-decoded."""
        raw = b"test-app-key-1234567890_padded!!"
        monkeypatch.setenv("APP_KEY", f"base64:{base64.b64encode(raw).decode()}")
        key = get_app_key()
        assert key == raw

    def test_reads_key_from_file(
        self, monkeypatch: MonkeyPatch, tmp_path: Path
    ) -> None:
        raw = b"test-app-key-1234567890_padded!!"
        key_file = tmp_path / "app.key"
        key_file.write_text(f"base64:{base64.b64encode(raw).decode()}")
        monkeypatch.setenv("APP_KEY", str(key_file))
        assert get_app_key() == raw

    def test_treats_valid_base64_text_as_raw_utf8(
        self, monkeypatch: MonkeyPatch
    ) -> None:
        """Bare APP_KEY values are not base64-decoded even if they look valid."""
        monkeypatch.setenv("APP_KEY", "SuperSecretKeyThatHappensToBeBase64==")
        key = get_app_key()
        assert key == b"SuperSecretKeyThatHappensToBeBase64=="

    def test_raises_if_key_too_short(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.setenv("APP_KEY", "not!!!base64")
        with pytest.raises(ValueError, match="at least 32 bytes"):
            get_app_key()
