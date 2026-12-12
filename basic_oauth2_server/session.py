"""Stateless encrypted session cookies.

The cookie payload is a small JSON document encrypted and authenticated with
AES-256-GCM using a key derived from ``APP_KEY``. The CSRF token lives inside
that cookie, so it is bound to one browser session and cannot be shared across
sessions.
"""

import base64
import json
import os
import secrets
import time
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SESSION_COOKIE = "oauth_session"
SESSION_TTL_SECONDS = 600
_NONCE_LEN = 12


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


@dataclass
class Session:
    """Data stored inside the encrypted cookie."""

    csrf_token: str
    username: str | None = None
    expires_at: int = field(
        default_factory=lambda: int(time.time()) + SESSION_TTL_SECONDS
    )

    @classmethod
    def new(cls, username: str | None = None) -> "Session":
        return cls(csrf_token=secrets.token_urlsafe(32), username=username)

    def is_expired(self) -> bool:
        return self.expires_at <= int(time.time())


class SessionCodec:
    """Encrypt and decrypt session cookies with ``APP_KEY``."""

    def __init__(self, app_key: bytes) -> None:
        if len(app_key) < 32:
            raise ValueError("APP_KEY must be at least 32 bytes for sessions")
        self._key = app_key[:32]

    def encode(self, session: Session) -> str:
        payload = json.dumps(
            {
                "csrf_token": session.csrf_token,
                "username": session.username,
                "expires_at": session.expires_at,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        nonce = os.urandom(_NONCE_LEN)
        ciphertext = AESGCM(self._key).encrypt(nonce, payload, None)
        return _b64url_encode(nonce + ciphertext)

    def decode(self, value: str) -> Session | None:
        try:
            raw = _b64url_decode(value)
            if len(raw) <= _NONCE_LEN:
                return None
            nonce, ciphertext = raw[:_NONCE_LEN], raw[_NONCE_LEN:]
            plaintext = AESGCM(self._key).decrypt(nonce, ciphertext, None)
            data = json.loads(plaintext)
            session = Session(
                csrf_token=data["csrf_token"],
                username=data.get("username"),
                expires_at=int(data["expires_at"]),
            )
        except Exception:  # noqa: BLE001 - invalid cookie means no session
            return None
        return None if session.is_expired() else session


__all__ = ["Session", "SessionCodec", "SESSION_COOKIE", "SESSION_TTL_SECONDS"]
