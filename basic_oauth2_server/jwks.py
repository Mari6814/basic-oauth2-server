"""JWKS (JSON Web Key Set) generation from configured private keys."""

from typing import Any

from jws_algorithms import AsymmetricAlgorithm

from basic_oauth2_server.config import KeyMaterial, ServerConfig


def _add_jwk(
    keys: list[dict[str, Any]],
    algorithm: AsymmetricAlgorithm,
    material: KeyMaterial,
) -> None:
    """Convert a private key to its public JWK and append it."""
    jwk = dict(algorithm.to_jwk(material.value))
    # One RSA key serves RS* and PS* alike, so omit the concrete "alg".
    if algorithm.name.startswith(("RS", "PS")):
        jwk.pop("alg", None)
    jwk["kid"] = material.id
    keys.append(jwk)


def build_jwks(config: ServerConfig) -> dict[str, list[dict[str, Any]]]:
    """Build a JWKS document from all configured asymmetric keys."""
    keys: list[dict[str, Any]] = []
    for algorithm, material in config.signing_keys.entries():
        _add_jwk(keys, algorithm, material)
    return {"keys": keys}
