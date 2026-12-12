# Basic OAuth 2.0 Authorization Server

## Why this exists

Sometimes you just need a quick and easy way to spin up an OAuth 2.0
authorization server for testing, development or prototyping. I built this to
get more familiar with the OAuth 2.0 spec and to have a simple tool for local
development that I actually understand, because I wrote it.

In integration tests of other systems I frequently test auth, and installing
Keycloak and setting it up in integration pipelines was too much work and too
slow. Instead of relying on an agent to produce a fully fake (though ultra
lightweight) OAuth2/OIDC server, I made this so the process is more structured
and tested, yet still lightweight.

There is no login page: users authenticate with HTTP Basic auth directly on
`/authorize`. Browsers receive a minimal HTML consent form; API clients receive
JSON. Clients can be confidential (PKCE + client secret) or public (PKCE only).

## Installation

```bash
pip install basic-oauth2-server
# or install the CLI in an isolated environment:
uv tool install basic-oauth2-server
```

Requires Python 3.12+.

## Quickstart

### Basic HMAC setup

```bash
# 1. Create a user. The password is read from stdin (or prompted on a terminal).
basic-oauth2-server users create --username alice

# 2. Create a client. The client secret is generated and printed once.
basic-oauth2-server clients create --client-id app \
  --redirect-uri http://localhost:8080/callback

# 3. Start the server with a signing key.
basic-oauth2-server serve --hs256-signing-secret dev=base64:c2lnbmtleQ==

# 4. Request a token.
curl http://localhost:8080/oauth2/token \
  -u "app:<printed-client-secret>" \
  -d grant_type=client_credentials
```

### Private keys for signing

```bash
basic-oauth2-server serve --eddsa-key eddsa=/path/to/private-key.pem
# For testing you can also inline the key: --eddsa-key eddsa=base64:...
```

The same `id=value` syntax works for every key family:
`--hs256-signing-secret`, `--hs384-signing-secret`, `--hs512-signing-secret`,
`--rsa-key`, `--ec-p256-key`, `--ec-p384-key`, `--ec-p521-key`, `--eddsa-key`.
The first key of a family signs; all asymmetric keys are published through
JWKS.

### OIDC client

```bash
basic-oauth2-server users create --username bob

basic-oauth2-server clients create --client-id oidc-app \
  --algorithm RS256 --oidc --scope openid --scope profile \
  --redirect-uri http://localhost:3000/callback

basic-oauth2-server serve --rsa-key main=/path/to/rsa-private-key.pem
```

The flow is: `GET /authorize` with the user's Basic credentials, confirm the
consent token at `/authorize/confirm` (same Basic credentials), then exchange
the code at `/oauth2/token`. PKCE is required; confidential clients also
authenticate at the token endpoint. OIDC clients use the discovery document at
`/.well-known/openid-configuration` and the userinfo endpoint at
`/oidc/userinfo`. The `openid` scope requires a client created with `--oidc`,
and ID tokens require an asymmetric algorithm.

## CLI overview

```
basic-oauth2-server <command> [options]

  serve       Start the OAuth server
  clients     Create, list and delete clients
  users       Create, list, delete and update user passwords
  auth-codes  Prune stored authorization codes
  config      Inspect XDG paths and the config file
  help        Detailed help pages for every command
```

Use `basic-oauth2-server help [command] [subcommand]` for details, or
`basic-oauth2-server <command> --help` for the generated flag reference.

## HTTP API

| Endpoint | Method | Description |
| --- | --- | --- |
| `/authorize` | GET | Validate an authorization request (Basic auth user) |
| `/authorize/confirm` | POST | Exchange a consent token for an authorization code |
| `/oauth2/token` | POST | `client_credentials`, `authorization_code`, `refresh_token` |
| `/oauth2/introspect` | POST | Inspect an access token (owner client only) |
| `/oauth2/revoke` | POST | Revoke a refresh token |
| `/.well-known/jwks.json` | GET | Public signing keys |
| `/.well-known/oauth-authorization-server` | GET | OAuth 2.0 server metadata |
| `/.well-known/openid-configuration` | GET | OpenID Connect discovery |
| `/oidc/userinfo` | GET | Claims for an OpenID Connect access token |
| `/health` | GET | Liveness probe |

## Development

```bash
uv run pytest tests
uv run ruff check basic_oauth2_server tests
```

## License

MIT
