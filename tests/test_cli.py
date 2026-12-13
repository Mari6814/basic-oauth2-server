"""Tests for the command-line interface."""

import os
import io
import json
import secrets
import subprocess
import sys
import base64
import hashlib
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from pytest import CaptureFixture

from basic_oauth2_server.cli import main
from basic_oauth2_server.db import (
    AuthorizationCode,
    ClientRepository,
    TokenRepository,
    UserRepository,
    database,
    init_db,
)
from basic_oauth2_server.config import ServerConfig


@pytest.fixture(autouse=True)
def app_key() -> None:
    os.environ["APP_KEY"] = "test-app-key-1234567890_padded!!"


@pytest.fixture
def db(tmp_path: Path) -> Generator[str, None, None]:
    """Yield a configured database path for CLI tests."""
    path = str(tmp_path / "test.db")
    init_db(path)
    yield path
    database.reset()


def _repo_config(
    db_path: str | None = None, refresh_token_expires_in: int = 2592000
) -> ServerConfig:
    """Build a repository config for helper operations."""
    return ServerConfig(
        db_path=db_path or database._db_path or "./oauth.db",
        refresh_token_expires_in=refresh_token_expires_in,
    )


def create_user(username: str, password: str) -> object:
    """Create a user through the repository."""
    with database.connect() as db:
        return UserRepository(db).create(username, password)


def get_user(username: str) -> object | None:
    """Load a user through the repository."""
    with database.connect() as db:
        return UserRepository(db).get(username)


def get_client(client_id: str) -> object | None:
    """Load a client through the repository."""
    with database.connect() as db:
        return ClientRepository(db).get(client_id)


def list_clients() -> list[object]:
    """List clients through the repository."""
    with database.connect() as db:
        return ClientRepository(db).list()


def create_authorization_code(
    *,
    client_id: str,
    user_id: str,
    redirect_uri: str | None,
    scope: str | None,
    audience: str | None,
    state: str | None,
    code_challenge: str | None,
    expires_in: int,
    consent_jti: str,
) -> str:
    """Create an authorization code through the repository."""
    with database.connect() as db:
        return TokenRepository(db, _repo_config()).create_authorization_code(
            client_id=client_id,
            user_id=user_id,
            redirect_uri=redirect_uri,
            scope=scope,
            audience=audience,
            state=state,
            code_challenge=code_challenge,
            code_challenge_method="S256",
            consent_jti=consent_jti,
            expires_in=expires_in,
        )


def get_session() -> object:
    """Return a raw SQLAlchemy session for direct inspection."""
    return database.connect()._session


class TestNoCommand:
    def test_no_command_prints_help_and_returns_1(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db])
        assert result == 1
        assert "usage" in capsys.readouterr().out.lower()


class TestClientsCreate:
    def test_create_client_default_algorithm(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db, "clients", "create", "-i", "clientA"])
        assert result == 0
        out = capsys.readouterr().out
        assert "OAUTH_CLIENT_ID=clientA" in out
        assert "OAUTH_CLIENT_SECRET=" in out
        assert "JWT_ALGORITHM=HS256" in out
        assert "JWT_SECRET=" not in out
        client = get_client("clientA")
        assert client is not None
        assert client.algorithm == "HS256"

    def test_create_client_with_explicit_secret(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(
            [
                "--db",
                db,
                "clients",
                "create",
                "-i",
                "clientB",
                "-s",
                "base64:" + base64.b64encode(b"mysecret").decode(),
            ]
        )
        assert result == 0
        out = capsys.readouterr().out
        # Secret was provided by user — should not be echoed back
        assert "OAUTH_CLIENT_SECRET=" not in out

    def test_create_client_with_scopes_and_audiences(self, db: str) -> None:
        result = main(
            [
                "--db",
                db,
                "clients",
                "create",
                "-i",
                "clientC",
                "-c",
                "read",
                "-c",
                "write",
                "-u",
                "https://api.example.com",
            ]
        )
        assert result == 0
        client = get_client("clientC")
        assert client is not None
        assert "read" in client.get_scopes_list()
        assert "write" in client.get_scopes_list()
        assert "https://api.example.com" in client.get_audiences_list()

    def test_create_client_autogenerates_id(self, db: str) -> None:
        result = main(["--db", db, "clients", "create"])
        assert result == 0
        clients = list_clients()
        assert len(clients) == 1

    def test_create_client_asymmetric_algorithm(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(
            ["--db", db, "clients", "create", "-i", "clientRS", "-a", "RS256"]
        )
        assert result == 0
        out = capsys.readouterr().out
        # Asymmetric: no signing secret is printed
        assert "JWT_SECRET=" not in out
        assert "JWT_ALGORITHM=RS256" in out
        client = get_client("clientRS")
        assert client is not None
        assert client.algorithm == "RS256"


class TestClientsList:
    def test_list_empty(self, db: str, capsys: CaptureFixture[str]) -> None:
        result = main(["--db", db, "clients", "list"])
        assert result == 0
        assert "No clients found" in capsys.readouterr().out

    def test_list_shows_created_clients(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        main(["--db", db, "clients", "create", "-i", "alpha"])
        main(["--db", db, "clients", "create", "-i", "beta"])
        capsys.readouterr()  # flush create output
        result = main(["--db", db, "clients", "list"])
        assert result == 0
        out = capsys.readouterr().out
        assert "alpha" in out
        assert "beta" in out


class TestClientsDelete:
    def test_delete_existing_client(self, db: str, capsys: CaptureFixture[str]) -> None:
        main(["--db", db, "clients", "create", "-i", "to-delete"])
        capsys.readouterr()
        result = main(["--db", db, "clients", "delete", "-d", "to-delete"])
        assert result == 0
        assert "Deleted" in capsys.readouterr().out
        assert get_client("to-delete") is None

    def test_delete_nonexistent_client_returns_1(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db, "clients", "delete", "-d", "ghost"])
        assert result == 1
        assert "not found" in capsys.readouterr().err

    def test_no_clients_subcommand_returns_1(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db, "clients"])
        assert result == 1


class TestUsersCreate:
    def test_create_user_with_password_flag(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db, "users", "create", "-u", "alice", "-p", "secret"])
        assert result == 0
        assert "Created user 'alice'" in capsys.readouterr().out
        user = get_user("alice")
        assert user is not None
        assert user.verify_password("secret")

    def test_create_user_prompts_when_no_password(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        with patch(
            "basic_oauth2_server.cli._read_password", return_value="prompted-pw"
        ) as mock_read:
            result = main(["--db", db, "users", "create", "-u", "bob"])
        assert result == 0
        mock_read.assert_called_once()
        assert get_user("bob") is not None

    def test_create_duplicate_user_returns_1(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        main(["--db", db, "users", "create", "-u", "carol", "-p", "pw"])
        capsys.readouterr()
        result = main(["--db", db, "users", "create", "-u", "carol", "-p", "pw2"])
        assert result == 1
        assert "already exists" in capsys.readouterr().err


class TestUsersList:
    def test_list_empty(self, db: str, capsys: CaptureFixture[str]) -> None:
        result = main(["--db", db, "users", "list"])
        assert result == 0
        assert "No users found" in capsys.readouterr().out

    def test_list_shows_created_users(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        main(["--db", db, "users", "create", "-u", "dave", "-p", "pw"])
        main(["--db", db, "users", "create", "-u", "eve", "-p", "pw"])
        capsys.readouterr()
        result = main(["--db", db, "users", "list"])
        assert result == 0
        out = capsys.readouterr().out
        assert "dave" in out
        assert "eve" in out

    def test_list_after_delete_omits_deleted_user(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        main(["--db", db, "users", "create", "-u", "frank", "-p", "pw"])
        main(["--db", db, "users", "create", "-u", "grace", "-p", "pw"])
        main(["--db", db, "users", "delete", "-u", "frank"])
        capsys.readouterr()
        result = main(["--db", db, "users", "list"])
        assert result == 0
        out = capsys.readouterr().out
        assert "frank" not in out
        assert "grace" in out


class TestUsersDelete:
    def test_delete_existing_user(self, db: str, capsys: CaptureFixture[str]) -> None:
        main(["--db", db, "users", "create", "-u", "frank", "-p", "pw"])
        capsys.readouterr()
        result = main(["--db", db, "users", "delete", "-u", "frank"])
        assert result == 0
        assert "Deleted" in capsys.readouterr().out
        assert get_user("frank") is None

    def test_delete_nonexistent_user_returns_1(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db, "users", "delete", "-u", "ghost"])
        assert result == 1
        assert "not found" in capsys.readouterr().err


class TestUsersUpdatePassword:
    def test_update_password_with_flag(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        main(["--db", db, "users", "create", "-u", "grace", "-p", "old-pw"])
        capsys.readouterr()
        result = main(
            ["--db", db, "users", "update-password", "-u", "grace", "-p", "new-pw"]
        )
        assert result == 0
        assert "Updated password" in capsys.readouterr().out
        user = get_user("grace")
        assert user is not None
        assert user.verify_password("new-pw")
        assert not user.verify_password("old-pw")

    def test_update_password_prompts_when_no_flag(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        main(["--db", db, "users", "create", "-u", "henry", "-p", "old-pw"])
        capsys.readouterr()
        with patch(
            "basic_oauth2_server.cli._read_password", return_value="prompted-new-pw"
        ) as mock_read:
            result = main(["--db", db, "users", "update-password", "-u", "henry"])
        assert result == 0
        mock_read.assert_called_once()
        user = get_user("henry")
        assert user is not None
        assert user.verify_password("prompted-new-pw")

    def test_update_password_nonexistent_user_returns_1(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(
            ["--db", db, "users", "update-password", "-u", "ghost", "-p", "pw"]
        )
        assert result == 1
        assert "not found" in capsys.readouterr().err

    def test_no_users_subcommand_returns_1(self, db: str) -> None:
        result = main(["--db", db, "users"])
        assert result == 1


class TestAuthCodesPrune:
    def test_prune_deletes_expired_rows(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        create_user("user-a", "pw")
        create_user("user-b", "pw")
        create_user("user-c", "pw")
        used_code = create_authorization_code(
            client_id="client-a",
            user_id="user-a",
            redirect_uri=None,
            scope="read",
            audience=None,
            state=None,
            code_challenge=None,
            expires_in=600,
            consent_jti=secrets.token_urlsafe(32),
        )
        expired_code = create_authorization_code(
            client_id="client-b",
            user_id="user-b",
            redirect_uri=None,
            scope="read",
            audience=None,
            state=None,
            code_challenge=None,
            expires_in=600,
            consent_jti=secrets.token_urlsafe(32),
        )
        active_code = create_authorization_code(
            client_id="client-c",
            user_id="user-c",
            redirect_uri=None,
            scope="read",
            audience=None,
            state=None,
            code_challenge=None,
            expires_in=600,
            consent_jti=secrets.token_urlsafe(32),
        )

        with get_session() as session:
            used = session.get(
                AuthorizationCode, hashlib.sha256(used_code.encode()).hexdigest()
            )
            expired = session.get(
                AuthorizationCode, hashlib.sha256(expired_code.encode()).hexdigest()
            )
            assert used is not None
            assert expired is not None
            used.used = True
            expired.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            session.commit()

        capsys.readouterr()
        result = main(["--db", db, "auth-codes", "prune"])

        assert result == 0
        out = capsys.readouterr().out
        assert "Pruned 1 authorization code row." in out

        with get_session() as session:
            # Used codes stay until expiration so their consent jti cannot replay.
            assert (
                session.get(
                    AuthorizationCode, hashlib.sha256(used_code.encode()).hexdigest()
                )
                is not None
            )
            assert (
                session.get(
                    AuthorizationCode, hashlib.sha256(expired_code.encode()).hexdigest()
                )
                is None
            )
            assert (
                session.get(
                    AuthorizationCode, hashlib.sha256(active_code.encode()).hexdigest()
                )
                is not None
            )

    def test_prune_with_no_matching_rows(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        create_user("user-active", "pw")
        create_authorization_code(
            client_id="client-active",
            user_id="user-active",
            redirect_uri=None,
            scope="read",
            audience=None,
            state=None,
            code_challenge=None,
            expires_in=600,
            consent_jti=secrets.token_urlsafe(32),
        )

        capsys.readouterr()
        result = main(["--db", db, "auth-codes", "prune"])
        assert result == 0
        assert "Pruned 0 authorization code rows." in capsys.readouterr().out

    def test_no_auth_codes_subcommand_returns_1(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db, "auth-codes"])
        assert result == 1


def test_env_bool_parses_false_values(monkeypatch) -> None:
    """OAUTH_TRUST_ALL_PROXIES=0/false must not enable proxy trust."""
    from basic_oauth2_server.cli import _env_bool

    monkeypatch.setenv("OAUTH_TRUST_ALL_PROXIES", "0")
    assert _env_bool("OAUTH_TRUST_ALL_PROXIES") is False
    monkeypatch.setenv("OAUTH_TRUST_ALL_PROXIES", "false")
    assert _env_bool("OAUTH_TRUST_ALL_PROXIES") is False
    monkeypatch.setenv("OAUTH_TRUST_ALL_PROXIES", "true")
    assert _env_bool("OAUTH_TRUST_ALL_PROXIES") is True


def test_pick_applies_cast_to_environment_values(monkeypatch) -> None:
    """Environment values are cast when a cast is requested."""
    from basic_oauth2_server.cli import _pick

    monkeypatch.setenv("OAUTH_PORT", "4321")
    assert _pick(None, None, "OAUTH_PORT", default=8080, cast=int) == 4321
    monkeypatch.delenv("OAUTH_PORT")
    assert _pick(None, None, "OAUTH_PORT", default=8080, cast=int) == 8080
    assert _pick(None, "from-file", "OAUTH_PORT", default=8080, cast=int) == "from-file"
    assert _pick("from-cli", "from-file", "OAUTH_PORT") == "from-cli"


class TestHelpCommand:
    def test_help_overview(self, capsys: CaptureFixture[str]) -> None:
        assert main(["help"]) == 0
        assert "basic-oauth2-server" in capsys.readouterr().out.lower()

    def test_help_topic_page(self, capsys: CaptureFixture[str]) -> None:
        assert main(["help", "clients", "create"]) == 0
        out = capsys.readouterr().out
        assert "clients create" in out
        assert "redirect-uri" in out

    def test_help_unknown_topic_returns_1(self, capsys: CaptureFixture[str]) -> None:
        assert main(["help", "bogus", "topic"]) == 1
        assert "no help page" in capsys.readouterr().err

    def test_help_rejects_path_traversal(self, capsys: CaptureFixture[str]) -> None:
        assert main(["help", "../../../etc/passwd"]) == 1
        assert "invalid help topic" in capsys.readouterr().err


class TestErrorReporting:
    def test_invalid_config_file_is_reported(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        config_dir = tmp_path / "config" / "basic-oauth2-server-py"
        config_dir.mkdir(parents=True)
        (config_dir / "config.toml").write_text("port = [\n", encoding="utf-8")
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        result = main(["--db", db, "users", "list"])
        assert result == 1
        assert "invalid config file" in capsys.readouterr().err

    def test_unusable_db_path_returns_1(self, capsys: CaptureFixture[str]) -> None:
        result = main(["--db", "/nonexistent-dir/oauth.db", "users", "list"])
        assert result == 1
        assert "Error:" in capsys.readouterr().err


class TestAppKeyFlag:
    def test_app_key_flag_is_exported_for_serve(
        self, db: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("APP_KEY", raising=False)
        with patch("basic_oauth2_server.server.run_server") as run_server:
            result = main(["--db", db, "--app-key", "flag-key", "serve"])
        assert result == 0
        run_server.assert_called_once()
        assert os.environ.get("APP_KEY") == "flag-key"


class TestClientsCreateValidation:
    def test_oidc_requires_redirect_uri(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db, "clients", "create", "-i", "c1", "--oidc"])
        assert result == 1
        assert "--oidc requires at least one --redirect-uri" in capsys.readouterr().err

    def test_oidc_requires_asymmetric_algorithm(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(
            [
                "--db",
                db,
                "clients",
                "create",
                "-i",
                "c2",
                "--oidc",
                "-r",
                "http://localhost/cb",
            ]
        )
        assert result == 1
        assert "asymmetric" in capsys.readouterr().err

    def test_public_rejects_client_secret(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(
            ["--db", db, "clients", "create", "-i", "c3", "--public", "-s", "base64:eg"]
        )
        assert result == 1
        assert "--public cannot be combined" in capsys.readouterr().err

    def test_public_client_has_no_secret(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        result = main(["--db", db, "clients", "create", "-i", "c4", "--public"])
        assert result == 0
        out = capsys.readouterr().out
        assert "OAUTH_CLIENT_SECRET=" not in out
        client = get_client("c4")
        assert client is not None
        assert client.is_public

    def test_skip_consent_flag_is_stored(self, db: str) -> None:
        result = main(["--db", db, "clients", "create", "-i", "c5", "--skip-consent"])
        assert result == 0
        client = get_client("c5")
        assert client is not None
        assert client.skip_consent

    def test_duplicate_client_id_returns_1(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        main(["--db", db, "clients", "create", "-i", "dup"])
        capsys.readouterr()
        result = main(["--db", db, "clients", "create", "-i", "dup"])
        assert result == 1
        assert "Error:" in capsys.readouterr().err


class TestSecretFromStdin:
    def test_raw_line_from_stdin(
        self, db: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO("raw-secret\n"))
        result = main(["--db", db, "clients", "create", "-i", "sc1", "-s", "-"])
        assert result == 0
        client = get_client("sc1")
        assert client is not None
        assert client.verify_client_secret(b"raw-secret")

    def test_prefixed_line_from_stdin(
        self, db: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        encoded = base64.b64encode(b"stdin-secret").decode()
        monkeypatch.setattr("sys.stdin", io.StringIO(f"base64:{encoded}\n"))
        result = main(["--db", db, "clients", "create", "-i", "sc2", "-s", "-"])
        assert result == 0
        client = get_client("sc2")
        assert client is not None
        assert client.verify_client_secret("stdin-secret")

    def test_file_path_from_stdin(
        self, db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret_file = tmp_path / "secret.txt"
        secret_file.write_text("file-secret", encoding="utf-8")
        monkeypatch.setattr("sys.stdin", io.StringIO(f"{secret_file}\n"))
        result = main(["--db", db, "clients", "create", "-i", "sc3", "-s", "-"])
        assert result == 0
        client = get_client("sc3")
        assert client is not None
        assert client.verify_client_secret("file-secret")


class TestReadPassword:
    def test_reads_from_stdin_when_not_a_tty(
        self, db: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO("streamed-pw\n"))
        result = main(["--db", db, "users", "create", "-u", "stdin-user"])
        assert result == 0
        user = get_user("stdin-user")
        assert user is not None
        assert user.verify_password("streamed-pw")

    def test_empty_password_is_rejected(
        self, db: str, monkeypatch: pytest.MonkeyPatch, capsys: CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
        result = main(["--db", db, "users", "create", "-u", "empty-user"])
        assert result == 1
        assert "password must not be empty" in capsys.readouterr().err


class TestJsonOutput:
    def test_clients_create_json(self, db: str, capsys: CaptureFixture[str]) -> None:
        result = main(["--json", "--db", db, "clients", "create", "-i", "jc1"])
        assert result == 0
        data = json.loads(capsys.readouterr().out)
        assert data["client_id"] == "jc1"
        assert data["public"] is False
        assert data["client_secret"]
        assert data["algorithm"] == "HS256"

    def test_clients_list_json(self, db: str, capsys: CaptureFixture[str]) -> None:
        main(["--db", db, "clients", "create", "-i", "jl-a"])
        main(["--db", db, "clients", "create", "-i", "jl-b"])
        capsys.readouterr()
        result = main(["--json", "--db", db, "clients", "list"])
        assert result == 0
        entries = json.loads(capsys.readouterr().out)
        assert {entry["client_id"] for entry in entries} == {"jl-a", "jl-b"}
        assert all("redirect_uris" in entry for entry in entries)

    def test_clients_delete_json(self, db: str, capsys: CaptureFixture[str]) -> None:
        main(["--db", db, "clients", "create", "-i", "jd1"])
        capsys.readouterr()
        result = main(["--json", "--db", db, "clients", "delete", "-d", "jd1"])
        assert result == 0
        assert json.loads(capsys.readouterr().out) == {
            "deleted": True,
            "client_id": "jd1",
        }

    def test_users_create_json(self, db: str, capsys: CaptureFixture[str]) -> None:
        result = main(
            ["--json", "--db", db, "users", "create", "-u", "json-user", "-p", "pw"]
        )
        assert result == 0
        data = json.loads(capsys.readouterr().out)
        assert data == {"created": True, "username": "json-user"}

    def test_users_list_json(self, db: str, capsys: CaptureFixture[str]) -> None:
        main(["--db", db, "users", "create", "-u", "u1", "-p", "pw"])
        capsys.readouterr()
        result = main(["--json", "--db", db, "users", "list"])
        assert result == 0
        users = json.loads(capsys.readouterr().out)
        assert users[0]["username"] == "u1"
        assert "created_at" in users[0]

    def test_users_delete_and_update_password_json(
        self, db: str, capsys: CaptureFixture[str]
    ) -> None:
        main(["--db", db, "users", "create", "-u", "u2", "-p", "pw"])
        capsys.readouterr()
        result = main(
            ["--json", "--db", db, "users", "update-password", "-u", "u2", "-p", "new"]
        )
        assert result == 0
        assert json.loads(capsys.readouterr().out) == {
            "updated": True,
            "username": "u2",
        }
        result = main(["--json", "--db", db, "users", "delete", "-u", "u2"])
        assert result == 0
        assert json.loads(capsys.readouterr().out) == {
            "deleted": True,
            "username": "u2",
        }

    def test_auth_codes_prune_json(self, db: str, capsys: CaptureFixture[str]) -> None:
        result = main(["--json", "--db", db, "auth-codes", "prune"])
        assert result == 0
        assert json.loads(capsys.readouterr().out) == {"pruned": 0}


class TestConfigPathsAndShow:
    def _isolate_xdg(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[Path, Path, Path]:
        config_root = tmp_path / "config"
        data_root = tmp_path / "data"
        state_root = tmp_path / "state"
        monkeypatch.setenv("XDG_CONFIG_HOME", str(config_root))
        monkeypatch.setenv("XDG_DATA_HOME", str(data_root))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_root))
        return config_root, data_root, state_root

    def test_config_paths_plain(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        self._isolate_xdg(tmp_path, monkeypatch)
        result = main(["--db", db, "config", "paths"])
        assert result == 0
        out = capsys.readouterr().out
        assert "config dir:" in out
        assert "database:" in out
        assert db in out

    def test_config_paths_json(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        self._isolate_xdg(tmp_path, monkeypatch)
        result = main(["--json", "--db", db, "config", "paths"])
        assert result == 0
        values = json.loads(capsys.readouterr().out)
        assert values["database"] == db
        assert values["config_dir"].startswith(str(tmp_path))

    def test_config_show_json_when_file_missing(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        self._isolate_xdg(tmp_path, monkeypatch)
        result = main(["--json", "--db", db, "config", "show"])
        assert result == 0
        data = json.loads(capsys.readouterr().out)
        assert data["exists"] is False
        assert data["contents"] is None
        assert data["effective_database"] == db

    def test_config_show_existing_file(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        self._isolate_xdg(tmp_path, monkeypatch)
        assert main(["--db", db, "config", "init"]) == 0
        capsys.readouterr()
        result = main(["--db", db, "config", "show"])
        assert result == 0
        out = capsys.readouterr().out
        assert "Configuration file:" in out
        assert "port" in out
        assert f"Effective database: {db}" in out

    def test_config_init_twice_returns_1(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        self._isolate_xdg(tmp_path, monkeypatch)
        assert main(["--db", db, "config", "init"]) == 0
        result = main(["--db", db, "config", "init"])
        assert result == 1
        assert "exists" in capsys.readouterr().err


class TestConfigCleanupMore:
    def test_cleanup_with_nothing_to_do(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        result = main(["--db", str(tmp_path / "nonexistent.db"), "config", "cleanup"])
        assert result == 0
        assert "Nothing to clean up." in capsys.readouterr().out

    def test_cleanup_confirmed_via_stdin(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        assert main(["--db", db, "config", "init"]) == 0
        config_file = tmp_path / "config" / "basic-oauth2-server-py" / "config.toml"
        assert config_file.exists()
        monkeypatch.setattr("sys.stdin", io.StringIO("y\n"))
        capsys.readouterr()
        result = main(["--db", db, "config", "cleanup"])
        assert result == 0
        captured = capsys.readouterr()
        assert "Continue? [y/N]" in captured.err
        assert "Removed" in captured.out
        assert not config_file.exists()
        assert not Path(db).exists()

    def test_cleanup_json_output(
        self,
        db: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        assert main(["--db", db, "config", "init"]) == 0
        config_file = tmp_path / "config" / "basic-oauth2-server-py" / "config.toml"
        capsys.readouterr()
        result = main(["--json", "--db", db, "config", "cleanup", "--yes"])
        assert result == 0
        out = capsys.readouterr().out
        # The command still prints the human-readable file list before the JSON.
        data = json.loads(out[out.rindex("{") :])
        assert str(config_file) in data["removed"]
        assert db in data["removed"]


class TestModuleEntryPoint:
    def test_module_entry_point_runs(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "basic_oauth2_server", "help"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0
        assert "basic-oauth2-server" in result.stdout.lower()


def test_config_file_takes_precedence_over_environment(
    db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local config file wins over environment variables (CLI still wins)."""
    config_root = tmp_path / "config"
    config_dir = config_root / "basic-oauth2-server-py"
    config_dir.mkdir(parents=True)
    (config_dir / "config.toml").write_text(
        'port = 4321\nhost = "127.0.0.2"\n', encoding="utf-8"
    )
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_root))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("OAUTH_PORT", "1234")
    monkeypatch.setenv("OAUTH_HOST", "127.0.0.3")

    with patch("basic_oauth2_server.server.run_server") as run_server:
        result = main(["--db", db, "serve"])

    assert result == 0
    config = run_server.call_args.args[0]
    assert config.port == 4321
    assert config.host == "127.0.0.2"

    with patch("basic_oauth2_server.server.run_server") as run_server:
        result = main(["--db", db, "serve", "--port", "5555"])

    assert result == 0
    assert run_server.call_args.args[0].port == 5555


class TestConfigCleanup:
    def test_cleanup_aborts_by_default(
        self, db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        assert main(["--db", db, "config", "init"]) == 0
        config_file = tmp_path / "config" / "basic-oauth2-server-py" / "config.toml"
        assert config_file.exists()
        monkeypatch.setattr("sys.stdin", io.StringIO("n\n"))
        assert main(["--db", db, "config", "cleanup"]) == 0
        assert config_file.exists()
        assert Path(db).exists()

    def test_cleanup_yes_removes_everything(
        self, db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        assert main(["--db", db, "config", "init"]) == 0
        config_file = tmp_path / "config" / "basic-oauth2-server-py" / "config.toml"
        assert config_file.exists()
        assert main(["--db", db, "config", "cleanup", "--yes"]) == 0
        assert not config_file.exists()
        assert not Path(db).exists()
        assert not (tmp_path / "config" / "basic-oauth2-server-py").exists()
