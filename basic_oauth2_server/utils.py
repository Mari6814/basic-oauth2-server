"""Utility functions."""

import base64
from pathlib import Path
from urllib.parse import urlencode


def append_query_params(url: str, params: dict[str, str | None]) -> str:
    """Merge parameters into a URL's query string without re-encoding it."""
    base, separator, fragment = url.partition("#")
    path, query_separator, query = base.partition("?")
    segments = query.split("&") if query_separator and query else []
    replaced = set(params)
    kept = [segment for segment in segments if segment.split("=", 1)[0] not in replaced]
    for key, value in params.items():
        if value is not None:
            kept.append(urlencode({key: value}))
    merged = "&".join(kept)
    result = f"{path}?{merged}" if merged else path
    return f"{result}#{fragment}" if separator else result


def decode_prefixed_utf8(value: str, allow_from_file: bool = False) -> bytes:
    """
    Decode a secret CLI value.

    Inline encodings are selected with a prefix:
        - ``base64:<base64 string>``: Standard base64 encoded value. Padding is optional.
        - ``base64url:<base64url string>``: URL-safe base64 encoded value. Padding is optional.
        - ``hex:<hex string>`` or ``0x<hex string>``: Hexadecimal encoded value.
        - ``-----BEGIN ...``: Inline PEM value.

    Everything else is treated as a file path (when ``allow_from_file`` is
    enabled). Plain inline text is deliberately not accepted so secrets do not
    end up in shell history or process listings.
    """
    if value.startswith("base64:"):
        encoded = value[7:]
        if not encoded:
            raise ValueError("Invalid base64 encoding: empty value")
        padding_needed = (4 - len(encoded) % 4) % 4
        encoded_padded = encoded + ("=" * padding_needed)
        try:
            return base64.b64decode(encoded_padded, validate=True)
        except Exception as e:
            raise ValueError(f"Invalid base64 encoding: {e}") from e

    if value.startswith("base64url:"):
        encoded = value[10:]
        if not encoded:
            raise ValueError("Invalid base64url encoding: empty value")
        padding_needed = (4 - len(encoded) % 4) % 4
        encoded_padded = encoded + ("=" * padding_needed)
        try:
            return base64.b64decode(encoded_padded, altchars=b"-_", validate=True)
        except Exception as e:
            raise ValueError(f"Invalid base64url encoding: {e}") from e

    if (is_hex := value.startswith("hex:")) or value.startswith("0x"):
        hex_value = value[4:] if is_hex else value[2:]
        if not hex_value:
            raise ValueError("Invalid hex encoding: empty value")
        try:
            return bytes.fromhex(hex_value)
        except Exception as e:
            raise ValueError(f"Invalid hex encoding: {e}") from e

    if value.startswith("-----"):
        return value.encode("utf-8")

    if allow_from_file:
        file_path = Path(value)
        if not file_path.is_file():
            raise FileNotFoundError(f"Secret file not found: {file_path}")
        return file_path.read_bytes()

    raise ValueError(
        "Plain secret values are not allowed; use base64:, hex: or a file path"
    )
