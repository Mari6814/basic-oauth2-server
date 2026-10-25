"""Configuration management for the OAuth server."""

import os
import base64
import secrets
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlparse
from typing import Self
from dataclasses import dataclass
from functools import cache
from jws_algorithms import AsymmetricAlgorithm
from .utils import decode_prefixed_utf8

APP_NAME = "basic-oauth2-server"


@dataclass(frozen=True)
class AppPaths:
    """XDG base directories used by the server."""

    config_dir: Path
    data_dir: Path
    state_dir: Path

    @classmethod
    def discover(cls) -> Self:
        """Resolve the directories from the environment."""
        home = Path(os.environ["HOME"]) if os.environ.get("HOME") else None

        def resolve(explicit: str, xdg: str, fallback: Path | None) -> Path:
            if value := os.environ.get(explicit):
                return Path(value)
            base = Path(os.environ[xdg]) if os.environ.get(xdg) else fallback
            if base is None:
                return Path(".") / APP_NAME
            return base / APP_NAME

        return cls(
            config_dir=resolve(
                "OAUTH_CONFIG_DIR",
                "XDG_CONFIG_HOME",
                home / ".config" if home else None,
            ),
            data_dir=resolve(
                "OAUTH_DATA_DIR",
                "XDG_DATA_HOME",
                home / ".local/share" if home else None,
            ),
            state_dir=resolve(
                "OAUTH_STATE_DIR",
                "XDG_STATE_HOME",
                home / ".local/state" if home else None,
            ),
        )

    def ensure_dirs(self) -> None:
        """Create all directories with private permissions."""
        for directory in (self.config_dir, self.data_dir, self.state_dir):
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, 0o700)

    def db_path(self) -> Path:
        """Default SQLite database path."""
        return self.data_dir / "oauth.db"

    def config_file(self) -> Path:
        """Path of the optional TOML configuration file."""
        return self.config_dir / "config.toml"

    def app_key_file(self) -> Path:
        """Path of the persisted generated APP_KEY."""
        return self.state_dir / "app.key"


@dataclass
class FileConfig:
    """Optional defaults loaded from the XDG configuration file."""

    app_url: str | None = None
    host: str | None = None
    port: int | None = None
    admin_host: str | None = None
    admin_port: int | None = None
    db_path: str | None = None
    token_expires_in: int | None = None
    refresh_token_expires_in: int | None = None
    rate_limit_per_minute: int | None = None

    _FIELDS = {
        "app_url",
        "host",
        "port",
        "admin_host",
        "admin_port",
        "db_path",
        "token_expires_in",
        "refresh_token_expires_in",
        "rate_limit_per_minute",
    }

    @classmethod
    def load(cls, path: Path) -> Self:
        """Load a configuration file, returning defaults when absent."""
        if not path.exists():
            return cls()
        with path.open("rb") as handle:
            data = tomllib.load(handle)
        unknown = set(data) - cls._FIELDS
        if unknown:
            raise ValueError(
                f"Unknown configuration keys in {path}: {', '.join(sorted(unknown))}"
            )
        return cls(**data)

    @classmethod
    def write_default(cls, path: Path) -> None:
        """Write a commented default configuration file."""
        if path.exists():
            raise FileExistsError(f"Configuration file already exists: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "# basic-oauth2-server configuration\n"
            "# CLI flags > this file > environment variables > defaults.\n"
            "# Only these server defaults are read from this file; admin\n"
            "# credentials, signing keys and bootstrap values are CLI/env options.\n"
            '# app_url = "http://localhost:8080"\n'
            '# host = "127.0.0.1"\n'
            "# port = 8080\n"
            '# admin_host = "127.0.0.1"\n'
            "# admin_port = 8081\n"
            '# db_path = "/path/to/oauth.db"\n'
            "# token_expires_in = 3600\n"
            "# refresh_token_expires_in = 2592000\n"
            "# rate_limit_per_minute = 20\n"
        )
        os.chmod(path, 0o600)


def _validate_app_url(app_url: str) -> None:
    """Validate that app_url is a non-empty absolute URI."""
    if not isinstance(app_url, str):
        raise ValueError("app_url must be a non-empty absolute URI")

    if app_url != app_url.strip() or not app_url:
        raise ValueError("app_url must be a non-empty absolute URI")

    parsed = urlparse(app_url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"app_url must be an absolute URI, got: {app_url!r}")


@dataclass(frozen=True)
class ServerConfig:
    """Configuration for the OAuth server."""

    host: str = "localhost"
    port: int = 8080
    db_path: str = "./oauth.db"
    # Used for rate-limiting behind proxy. When enabled, will trust any and all X-Forwarded-For headers. Make sure the header runs behind a proxy.
    # TODO: I don't think we need this, I think nginx just sets the IP it wants
    trust_proxy: bool = False
    # Issuer URL for JWT 'iss' claim
    app_url: str = "http://localhost:8080"
    # Private keys for asymmetric algorithms (each algorithm family needs its own key)
    # TODO: These types don't clarify if these are the actual keys or paths to the keys? Maybe we should use NewTypes for key- id, path & loaded key
    rsa_private_key: str | None = None  # For RS256, RS384, RS512, PS256, PS384, PS512
    ec_p256_private_key: str | None = None  # For ES256
    ec_p384_private_key: str | None = None  # For ES384
    ec_p521_private_key: str | None = None  # For ES512
    eddsa_private_key: str | None = None  # For EdDSA
    # These will be added to the JWT 'kid' header and the jwks.json 'kid' field if set
    rsa_key_id: str | None = None
    ec_p256_key_id: str | None = None
    ec_p384_key_id: str | None = None
    ec_p521_key_id: str | None = None
    eddsa_key_id: str | None = None
    # Token expiry in seconds (default: 3600 = 1 hour)
    # TODO: These types also don't clarify if seconds or what they are. Need NewTypes for this.
    token_expires_in: int = 3600
    refresh_token_expires_in: int = 2592000
    # Requests per minute per IP on sensitive endpoints (0 disables).
    rate_limit_per_minute: int = 20

    def __post_init__(self) -> None:
        """Validate fields that affect token claim correctness."""
        _validate_app_url(self.app_url)

    @cache
    def load_private_key(
        self, algorithm: AsymmetricAlgorithm
    ) -> tuple[bytes, str | None]:
        """
        Load the appropriate private key and key ID for the given algorithm.

        I know that this method keeps the secret in-memory, but tihs is a dev
        tool and I want to keep it simple, so its fine.

        Returns:
            (private_key_bytes, key_id)
        """
        match algorithm:
            case (
                AsymmetricAlgorithm.RS256
                | AsymmetricAlgorithm.RS384
                | AsymmetricAlgorithm.RS512
                | AsymmetricAlgorithm.PS256
                | AsymmetricAlgorithm.PS384
                | AsymmetricAlgorithm.PS512
            ):
                key_str = self.rsa_private_key
                key_id = self.rsa_key_id
            case AsymmetricAlgorithm.ES256:
                key_str = self.ec_p256_private_key
                key_id = self.ec_p256_key_id
            case AsymmetricAlgorithm.ES384:
                key_str = self.ec_p384_private_key
                key_id = self.ec_p384_key_id
            case AsymmetricAlgorithm.ES512:
                key_str = self.ec_p521_private_key
                key_id = self.ec_p521_key_id
            case AsymmetricAlgorithm.EdDSA:
                key_str = self.eddsa_private_key
                key_id = self.eddsa_key_id
            case _:  # pragma: no cover
                raise ValueError(f"Unsupported algorithm: {algorithm}")

        if not key_str:
            raise ValueError(
                f"No private key configured for {algorithm}. "
                f"Set the appropriate --*-private-key option or environment variable."
            )
        return decode_prefixed_utf8(key_str, allow_from_file=True), key_id

    @classmethod
    def from_env(cls) -> Self:
        """Create configuration from environment variables."""
        return cls(
            host=os.environ.get("OAUTH_HOST", "127.0.0.1"),
            port=int(os.environ.get("OAUTH_PORT", "8080")),
            db_path=os.environ.get("OAUTH_DB_PATH", ""),
            trust_proxy=os.environ.get("OAUTH_TRUST_PROXY", "").lower()
            in ("1", "true", "yes"),
            app_url=os.environ.get("APP_URL", "http://localhost:8080"),
            rsa_private_key=os.environ.get("OAUTH_RSA_PRIVATE_KEY"),
            ec_p256_private_key=os.environ.get("OAUTH_EC_P256_PRIVATE_KEY"),
            ec_p384_private_key=os.environ.get("OAUTH_EC_P384_PRIVATE_KEY"),
            ec_p521_private_key=os.environ.get("OAUTH_EC_P521_PRIVATE_KEY"),
            eddsa_private_key=os.environ.get("OAUTH_EDDSA_PRIVATE_KEY"),
            rsa_key_id=os.environ.get("OAUTH_RSA_KEY_ID"),
            ec_p256_key_id=os.environ.get("OAUTH_EC_P256_KEY_ID"),
            ec_p384_key_id=os.environ.get("OAUTH_EC_P384_KEY_ID"),
            ec_p521_key_id=os.environ.get("OAUTH_EC_P521_KEY_ID"),
            eddsa_key_id=os.environ.get("OAUTH_EDDSA_KEY_ID"),
            token_expires_in=int(os.environ.get("OAUTH_TOKEN_EXPIRES_IN", "3600")),
            refresh_token_expires_in=int(
                os.environ.get("OAUTH_REFRESH_TOKEN_EXPIRES_IN", "2592000")
            ),
            rate_limit_per_minute=int(
                os.environ.get("OAUTH_RATE_LIMIT_PER_MINUTE", "20")
            ),
        )


@dataclass
class AdminConfig:
    """Configuration for the admin dashboard."""

    app_url: str = "http://localhost:8080"
    host: str = "127.0.0.1"
    port: int = 8081
    db_path: str = ""
    auth_user: str | None = None
    auth_password: str | None = None

    def __post_init__(self) -> None:
        """Validate app_url for generated links and callbacks."""
        _validate_app_url(self.app_url)

    @classmethod
    def from_env(cls) -> Self:
        """Create configuration from environment variables."""
        return cls(
            app_url=os.environ.get("APP_URL", "http://localhost:8080"),
            host=os.environ.get("OAUTH_ADMIN_HOST", "127.0.0.1"),
            port=int(os.environ.get("OAUTH_ADMIN_PORT", "8081")),
            db_path=os.environ.get("OAUTH_DB_PATH", ""),
            auth_user=os.environ.get("OAUTH_ADMIN_AUTH_USER"),
            auth_password=os.environ.get("OAUTH_ADMIN_AUTH_PASSWORD"),
        )


def ensure_app_key(paths: AppPaths | None = None) -> None:
    """Ensure APP_KEY is set, persisting a generated key in the XDG state dir.

    Existing keys are reused across restarts. A newly generated key is printed
    once to stdout and a warning is printed to stderr.
    """
    if os.environ.get("APP_KEY"):
        return
    paths = paths or AppPaths.discover()
    paths.ensure_dirs()
    key_file = paths.app_key_file()
    if key_file.exists():
        os.environ["APP_KEY"] = key_file.read_text().strip()
        return

    raw = secrets.token_bytes(32)
    b64 = base64.b64encode(raw).decode()
    key = f"base64:{b64}"
    key_file.write_text(key)
    os.chmod(key_file, 0o600)
    os.environ["APP_KEY"] = key
    print(f"APP_KEY={key}")
    print(
        "WARNING: APP_KEY was not set. A key was generated and stored in "
        f"'{key_file}'. Export it to keep using the same key on other machines.",
        file=sys.stderr,
    )


def get_app_key() -> bytes:
    """Get the APP_KEY for encryption, raising if not set or too short.

    Accepts ``base64:...``, a path to a key file, or raw text.
    """
    key = os.environ.get("APP_KEY")
    if not key:
        raise ValueError("APP_KEY environment variable is required")

    if Path(key).is_file():
        key = Path(key).read_text().strip()

    if key.startswith("base64:"):
        key_bytes = base64.b64decode(key[len("base64:") :])
    else:
        key_bytes = key.encode("utf-8")

    if len(key_bytes) < 32:
        raise ValueError(
            f"APP_KEY must decode to at least 32 bytes, got {len(key_bytes)}. "
            'Generate a new key with: python -c "import secrets, base64; '
            "print('APP_KEY=' + base64.b64encode(secrets.token_bytes(32)).decode())\""
        )
    return key_bytes
