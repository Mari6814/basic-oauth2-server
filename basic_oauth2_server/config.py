"""Configuration management for the OAuth server."""

import os
import base64
import secrets
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlparse
from typing import Self
from dataclasses import dataclass, field
from jws_algorithms import AsymmetricAlgorithm
from .utils import decode_prefixed_utf8

APP_NAME = "basic-oauth2-server-py"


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
    db_path: str | None = None
    token_expires_in: int | None = None
    refresh_token_expires_in: int | None = None
    rate_limit_per_minute: int | None = None

    _FIELDS = {
        "app_url",
        "host",
        "port",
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
        for name in (
            "port",
            "admin_port",
            "token_expires_in",
            "refresh_token_expires_in",
            "rate_limit_per_minute",
        ):
            value = data.get(name)
            if value is not None and (
                not isinstance(value, int) or isinstance(value, bool)
            ):
                raise ValueError(f"{name} must be an integer in {path}")
        for name in ("app_url", "host", "db_path"):
            value = data.get(name)
            if value is not None and not isinstance(value, str):
                raise ValueError(f"{name} must be a string in {path}")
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
            "# Only these server defaults are read from this file; signing\n"
            "# keys and other secrets are CLI or environment options.\n"
            '# app_url = "http://localhost:8080"\n'
            '# host = "127.0.0.1"\n'
            "# port = 8080\n"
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
class KeyMaterial:
    """One configured signing key."""

    id: str
    value: bytes


def parse_key_entries(value: str) -> list[KeyMaterial]:
    """Parse ``id=secret,id2=secret2`` key entries."""
    out: list[KeyMaterial] = []
    for entry in value.split(","):
        entry = entry.strip()
        if not entry:
            continue
        if "=" not in entry:
            raise ValueError(f"Invalid key entry '{entry}': expected id=value")
        key_id, secret = entry.split("=", 1)
        key_id = key_id.strip()
        secret = secret.strip()
        if not key_id:
            raise ValueError("Key id must not be empty")
        if not secret:
            raise ValueError(f"Key '{key_id}' has an empty value")
        if any(key.id == key_id for key in out):
            raise ValueError(f"Duplicate key id '{key_id}'")
        out.append(
            KeyMaterial(
                id=key_id,
                value=decode_prefixed_utf8(secret, allow_from_file=True),
            )
        )
    if not out:
        raise ValueError("No key entries provided")
    return out


@dataclass(frozen=True)
class SigningKeys:
    """Server-level signing keys, grouped by algorithm family."""

    hs256: tuple[KeyMaterial, ...] = ()
    hs384: tuple[KeyMaterial, ...] = ()
    hs512: tuple[KeyMaterial, ...] = ()
    rsa: tuple[KeyMaterial, ...] = ()
    ec_p256: tuple[KeyMaterial, ...] = ()
    ec_p384: tuple[KeyMaterial, ...] = ()
    ec_p521: tuple[KeyMaterial, ...] = ()
    eddsa: tuple[KeyMaterial, ...] = ()

    def all_for(self, algorithm) -> tuple[KeyMaterial, ...]:
        """All keys of the algorithm's family (for rotation-aware verification)."""
        name = algorithm.name
        if name == "HS256":
            return self.hs256
        if name == "HS384":
            return self.hs384
        if name == "HS512":
            return self.hs512
        if name == "ES256":
            return self.ec_p256
        if name == "ES384":
            return self.ec_p384
        if name == "ES512":
            return self.ec_p521
        if name == "EdDSA":
            return self.eddsa
        return self.rsa

    def get(self, algorithm) -> KeyMaterial | None:
        """Return the first key used for signing with the given algorithm."""
        keys = self.all_for(algorithm)
        return keys[0] if keys else None

    def asymmetric_algorithm_names(self) -> list[str]:
        """Algorithms that can be used with the configured asymmetric keys."""
        out: list[str] = []
        if self.rsa:
            out.extend(["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"])
        if self.ec_p256:
            out.append("ES256")
        if self.ec_p384:
            out.append("ES384")
        if self.ec_p521:
            out.append("ES512")
        if self.eddsa:
            out.append("EdDSA")
        return out

    def entries(self) -> list[tuple[AsymmetricAlgorithm, KeyMaterial]]:
        """All asymmetric keys, for JWKS generation."""
        out: list[tuple[AsymmetricAlgorithm, KeyMaterial]] = []
        for algorithm, keys in (
            (AsymmetricAlgorithm.RS256, self.rsa),
            (AsymmetricAlgorithm.ES256, self.ec_p256),
            (AsymmetricAlgorithm.ES384, self.ec_p384),
            (AsymmetricAlgorithm.ES512, self.ec_p521),
            (AsymmetricAlgorithm.EdDSA, self.eddsa),
        ):
            for key in keys:
                out.append((algorithm, key))
        return out

    def is_empty(self) -> bool:
        """Whether no key at all is configured."""
        return not (
            self.hs256
            or self.hs384
            or self.hs512
            or self.rsa
            or self.ec_p256
            or self.ec_p384
            or self.ec_p521
            or self.eddsa
        )

    @classmethod
    def from_values(
        cls,
        *,
        hs256: str | None = None,
        hs384: str | None = None,
        hs512: str | None = None,
        rsa: str | None = None,
        ec_p256: str | None = None,
        ec_p384: str | None = None,
        ec_p521: str | None = None,
        eddsa: str | None = None,
    ) -> Self:
        """Build from the CLI/env `id=value,...` strings."""
        values = {
            "hs256": hs256,
            "hs384": hs384,
            "hs512": hs512,
            "rsa": rsa,
            "ec_p256": ec_p256,
            "ec_p384": ec_p384,
            "ec_p521": ec_p521,
            "eddsa": eddsa,
        }
        kwargs = {
            name: tuple(parse_key_entries(value))
            for name, value in values.items()
            if value
        }
        return cls(**kwargs)


@dataclass(frozen=True)
class ServerConfig:
    """Configuration for the OAuth server."""

    host: str = "127.0.0.1"
    port: int = 8080
    db_path: str = ""
    # Trust every X-Forwarded-* header. Only enable behind a proxy that sanitizes them.
    trust_all_proxies: bool = False
    # Issuer URL for JWT 'iss' claim
    app_url: str = "http://localhost:8080"
    signing_keys: SigningKeys = field(default_factory=SigningKeys)
    # Token expiry in seconds (default: 3600 = 1 hour)
    token_expires_in: int = 3600
    refresh_token_expires_in: int = 2592000
    # Requests per minute per IP on sensitive endpoints (0 disables).
    rate_limit_per_minute: int = 20

    def __post_init__(self) -> None:
        """Validate fields that affect token claim correctness."""
        _validate_app_url(self.app_url)
        if not 0 <= self.port <= 65535:
            raise ValueError("port must be between 0 and 65535")

    def load_private_key(self, algorithm) -> tuple[bytes, str]:
        """Return the configured private key and key id for an algorithm."""
        material = self.signing_keys.get(algorithm)
        if material is None:
            raise ValueError(
                f"No private key configured for {algorithm}. "
                "Set the appropriate key option or environment variable."
            )
        return material.value, material.id

    @classmethod
    def from_env(cls) -> Self:
        """Create configuration from environment variables."""
        return cls(
            host=os.environ.get("OAUTH_HOST", "127.0.0.1"),
            port=int(os.environ.get("OAUTH_PORT", "8080")),
            db_path=os.environ.get("OAUTH_DB_PATH", ""),
            trust_all_proxies=os.environ.get("OAUTH_TRUST_ALL_PROXIES", "").lower()
            in ("1", "true", "yes"),
            app_url=os.environ.get("APP_URL", "http://localhost:8080"),
            signing_keys=SigningKeys.from_values(
                hs256=os.environ.get("OAUTH_HS256_SIGNING_SECRETS"),
                hs384=os.environ.get("OAUTH_HS384_SIGNING_SECRETS"),
                hs512=os.environ.get("OAUTH_HS512_SIGNING_SECRETS"),
                rsa=os.environ.get("OAUTH_RSA_KEYS"),
                ec_p256=os.environ.get("OAUTH_EC_P256_KEYS"),
                ec_p384=os.environ.get("OAUTH_EC_P384_KEYS"),
                ec_p521=os.environ.get("OAUTH_EC_P521_KEYS"),
                eddsa=os.environ.get("OAUTH_EDDSA_KEYS"),
            ),
            token_expires_in=int(os.environ.get("OAUTH_TOKEN_EXPIRES_IN", "3600")),
            refresh_token_expires_in=int(
                os.environ.get("OAUTH_REFRESH_TOKEN_EXPIRES_IN", "2592000")
            ),
            rate_limit_per_minute=int(
                os.environ.get("OAUTH_RATE_LIMIT_PER_MINUTE", "20")
            ),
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
