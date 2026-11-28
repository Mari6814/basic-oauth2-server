# OIDC consumer example

A minimal relying party for the server's OpenID Connect support. It uses
[Authlib](https://authlib.org/) as an independent JOSE implementation, so the
ID token is validated by a library rather than by this project's own code.

## What it checks

1. Fetches `/.well-known/openid-configuration`.
2. Starts the authorization-code + PKCE flow at `/authorize` (the user
   authenticates with HTTP Basic auth and the server returns a consent token).
3. Confirms the consent token at `/authorize/confirm`, which redirects with
   `code` and `state`.
4. Exchanges the code at `/oauth2/token`.
5. Validates the returned ID token with Authlib against
   `/.well-known/jwks.json` and checks `iss`, `aud`, `sub` and `nonce`.
6. Calls `/oidc/userinfo` with the access token.

If all of that succeeds it prints `OIDC consumer OK`.

## Run with a container

```bash
make up
```

Requirements: `podman` (or `CONTAINER=docker`), the `basic-oauth2-server`
binary on `PATH`, and the example RSA key at `../../tests/keys/rsa-private.pem`
(override with `KEY=/path/to/key.pem`).

## Run without a container

Start a server with an OIDC client, then run the consumer directly:

```bash
ISSUER=http://127.0.0.1:18080 python consumer.py
```

Environment variables: `ISSUER`, `USERNAME`, `PASSWORD`, `CLIENT_ID`,
`REDIRECT_URI`.
