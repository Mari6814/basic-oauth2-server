# Basic OAuth 2.0 Authorization Server

A lightweight OAuth 2.0 authorization server for local development and
integration testing, written in Python. It can serve the OAuth endpoints and an
optional admin dashboard at the same time.

There is no frontend: users authenticate with HTTP Basic auth directly on
`/authorize`. Clients can be confidential (PKCE + client secret) or public
(PKCE only).

## Features

- **Client credentials grant** for confidential clients.
- **Authorization code grant with PKCE (S256)** for public and confidential
  clients; `state` is preserved end to end.
- **Refresh tokens**: opaque, stored hashed in SQLite, rotated on every use,
  with reuse detection that revokes the whole token family.
- **No implicit flow**: `response_type` must be `code`.
- **JWT access tokens** signed per client with `HS256/384/512`,
  `RS256/384/512`, `PS256/384/512`, `ES256`, `ES384`, `ES512` or `EdDSA`
  (Ed25519).
- **JWKS endpoint** so other services can verify tokens locally.
- **Introspection and revocation** endpoints, restricted to the client that
  owns the token.
- **SQLite persistence**. Client secrets are HMAC-SHA256 hashes, signing
  secrets are AES-256-GCM encrypted with `APP_KEY`, and bearer tokens are
  stored as SHA-256 hashes.
- **Optional admin dashboard** (server-rendered HTML, no JavaScript) for
  managing clients and users.
- **XDG-compliant storage** for configuration, data and state.

## Installation

```bash
pip install basic-oauth2-server
```

## Quick start

Create a user and a client and start the server in one command:

```bash
basic-oauth2-server serve \
  --create-default-user \
  --default-username alice \
  --default-password secret \
  --create-default-client \
  --default-client-id app \
  --default-client-secret base64:YXBwc2VjcmV0 \
  --default-client-signing-secret base64:c2lnbmtleQ== \
  --default-client-scopes "read write" \
  --default-client-redirect-uris "http://localhost:8080/callback" \
  --port 8080
```

Request a client-credentials token:

```bash
curl http://localhost:8080/oauth2/token \
  -u app:appsecret \
  -d grant_type=client_credentials \
  -d scope=read
```

The **token endpoint** accepts client secrets both as the raw value and as
standard base64. CLI options that take secrets use the
[secret value protocol](#secret-values) below. Start the admin dashboard
alongside the server with `--admin-port 8081`.

## CLI

```
basic-oauth2-server <command> [options]

Commands:
  serve       Start the OAuth server (optionally with admin dashboard)
  admin       Start only the admin dashboard
  clients     Manage OAuth clients (create, list, delete)
  users       Manage users (create, list, delete, update-password)
  auth-codes  Manage authorization codes (prune)
  config      Inspect XDG paths / config file (paths, show, init)
```

Run `basic-oauth2-server <command> --help` for every option.

### Global options

| Option | Environment | Description |
| --- | --- | --- |
| `--db PATH` | `OAUTH_DB_PATH` | SQLite database path |
| `--app-url URL` | `APP_URL` | Issuer URL for the JWT `iss` claim |
| `--app-key KEY` | `APP_KEY` | Encryption key (`base64:...` or >=32 raw bytes) |
| `--json` | - | Machine-readable output for list commands |

### serve

| Option | Environment | Default |
| --- | --- | --- |
| `--host` | `OAUTH_HOST` | `127.0.0.1` |
| `--port` | `OAUTH_PORT` | `8080` (`0` = random) |
| `--admin-host` | `OAUTH_ADMIN_HOST` | `127.0.0.1` |
| `--admin-port` | `OAUTH_ADMIN_PORT` | disabled unless set |
| `--admin-auth-user` | `OAUTH_ADMIN_AUTH_USER` | - |
| `--admin-auth-password` | `OAUTH_ADMIN_AUTH_PASSWORD` | - |
| `--token-expires-in` | `OAUTH_TOKEN_EXPIRES_IN` | `3600` |
| `--refresh-token-expires-in` | `OAUTH_REFRESH_TOKEN_EXPIRES_IN` | `2592000` |
| `--rate-limit-per-minute` | `OAUTH_RATE_LIMIT_PER_MINUTE` | `20` (`0` disables) |
| `--trust-proxy` | `OAUTH_TRUST_PROXY` | `false` |

#### Signing keys

One private key per algorithm family:

| Option | Environment | Used by |
| --- | --- | --- |
| `--rsa-private-key` / `--rsa-key-id` | `OAUTH_RSA_PRIVATE_KEY` / `OAUTH_RSA_KEY_ID` | RS*, PS* |
| `--ec-p256-private-key` / `--ec-p256-key-id` | `OAUTH_EC_P256_PRIVATE_KEY` / `OAUTH_EC_P256_KEY_ID` | ES256 |
| `--ec-p384-private-key` / `--ec-p384-key-id` | `OAUTH_EC_P384_PRIVATE_KEY` / `OAUTH_EC_P384_KEY_ID` | ES384 |
| `--ec-p521-private-key` / `--ec-p521-key-id` | `OAUTH_EC_P521_PRIVATE_KEY` / `OAUTH_EC_P521_KEY_ID` | ES512 |
| `--eddsa-private-key` / `--eddsa-key-id` | `OAUTH_EDDSA_PRIVATE_KEY` / `OAUTH_EDDSA_KEY_ID` | EdDSA |

Keys are read through the [secret value protocol](#secret-values). Key ids are
included as `kid` in JWT headers and in the JWKS document.

#### Default bootstrap

These options create a ready-to-use user/client on startup. They are also
triggered when the matching environment variables are set.

| Option | Environment | Default |
| --- | --- | --- |
| `--create-default-client` | - | off |
| `--default-client-id` | `OAUTH_DEFAULT_CLIENT_ID` | `default` |
| `--default-client-secret` | `OAUTH_DEFAULT_CLIENT_SECRET` | generated and printed |
| `--default-client-algorithm` | `OAUTH_DEFAULT_CLIENT_ALGORITHM` | `HS256` |
| `--default-client-signing-secret` | `OAUTH_DEFAULT_CLIENT_SIGNING_SECRET` | generated and printed (HS*) |
| `--default-client-scopes` | `OAUTH_DEFAULT_CLIENT_SCOPES` | - |
| `--default-client-audiences` | `OAUTH_DEFAULT_CLIENT_AUDIENCES` | - |
| `--default-client-redirect-uris` | `OAUTH_DEFAULT_CLIENT_REDIRECT_URIS` | - |
| `--output FILE` | - | print instead of writing a file |
| `--create-default-user` | - | off |
| `--default-username` | `OAUTH_DEFAULT_USERNAME` | `default` |
| `--default-password` | `OAUTH_DEFAULT_PASSWORD` | prompted |

### clients

```bash
# Confidential client: secret and HMAC signing secret are generated
basic-oauth2-server clients create --client-id my-app --algorithm HS256

# Public PKCE client (no client secret)
basic-oauth2-server clients create --client-id spa --public \
  --redirect-uri https://spa.example.com/callback --algorithm HS256

# Confidential PKCE client with an inline secret
basic-oauth2-server clients create --client-id web --client-secret base64:czNjcmV0 \
  --redirect-uri https://web.example.com/callback --algorithm ES256

basic-oauth2-server clients list [--json]
basic-oauth2-server clients delete --client-id my-app
```

### users

```bash
basic-oauth2-server users create --username alice --password secret
basic-oauth2-server users list [--json]
basic-oauth2-server users update-password --username alice --password new
basic-oauth2-server users delete --username alice
```

### auth-codes

```bash
basic-oauth2-server auth-codes prune
```

### admin

```bash
basic-oauth2-server admin --port 8081 --auth-user admin --auth-password secret
```

The dashboard is a local development tool and is not intended to run
permanently. Keep it bound to loopback; if you expose it, add your own
authentication, TLS and network restrictions.

### config

```bash
basic-oauth2-server config paths   # print all XDG paths
basic-oauth2-server config show    # show config.toml and effective DB path
basic-oauth2-server config init    # write a commented default config
```

## Secret values

Options that take secrets (`--client-secret`, `--signing-secret`, private key
options, ...) use this protocol:

| Form | Meaning |
| --- | --- |
| `base64:<value>` | Inline standard base64 (padding optional) |
| `base64url:<value>` | Inline URL-safe base64 |
| `hex:<value>` / `0x<value>` | Inline hexadecimal |
| `-----BEGIN ...` | Inline PEM |
| anything else | **File path** containing the raw secret |

Plain inline text is not accepted, and there is no `@` prefix: file paths are
the default so shell autocompletion works. Secret files are read **verbatim**;
use `printf` rather than `echo` if the trailing newline matters.

`APP_KEY` follows the same idea (`base64:...`, a file path, or raw text of at
least 32 bytes). Passwords and the interactive password prompt are literal
strings, not secret files.

## XDG storage

| Purpose | Location |
| --- | --- |
| Config file (`config.toml`) | `$XDG_CONFIG_HOME/basic-oauth2-server/` |
| SQLite database | `$XDG_DATA_HOME/basic-oauth2-server/oauth.db` |
| Generated app key, pid/server info | `$XDG_STATE_HOME/basic-oauth2-server/` |

`OAUTH_CONFIG_DIR`, `OAUTH_DATA_DIR` and `OAUTH_STATE_DIR` override the
respective directories (useful for integration tests).

When `APP_KEY` is not provided, a random key is generated, stored with `0600`
permissions in the state directory and printed once, so it survives restarts.

Configuration precedence is: **CLI flag > config file > environment variable >
built-in default**. A `config.toml` is read from the XDG config directory; see
`config init` for the available keys. Unknown keys and parse errors are
reported instead of being ignored. Only server defaults belong in the file:
signing keys, admin credentials and bootstrap client/user values are CLI or
environment options.

## HTTP API

| Endpoint | Method | Description |
| --- | --- | --- |
| `/authorize` | GET | Validate an authorization request (Basic auth user) |
| `/authorize/confirm` | POST | Exchange a consent token for an authorization code |
| `/oauth2/token` | POST | `client_credentials`, `authorization_code`, `refresh_token` |
| `/oauth2/introspect` | POST | Inspect an access token |
| `/oauth2/revoke` | POST | Revoke a refresh token |
| `/.well-known/jwks.json` | GET | Public signing keys |
| `/.well-known/oauth-authorization-server` | GET | Authorization server metadata |

### `/authorize` and `prompt`

The user authenticates with HTTP Basic auth. Supported `prompt` values:

- `none`: never show a Basic-auth challenge. If credentials are missing or
  invalid, redirect to the client with `error=login_required` (and `state`).
  Cannot be combined with other values.
- `login` / `select_account`: require credentials for this request; a missing
  header yields `401` with `stale=true`. This server keeps no session, so
  credentials are always revalidated.
- `consent`: accepted; consent is always required.
- Anything else: `400 invalid_request`.

`/authorize` returns JSON with the validated parameters, a signed consent
token and `confirm_url`. Posting `token` (or `consent_token`) to
`/authorize/confirm` with the same Basic auth as `/authorize` returns a `302`
redirect with `code` and `state`.

### Token endpoint

```bash
# client_credentials
curl -u app:appsecret -d grant_type=client_credentials \
  http://localhost:8080/oauth2/token

# authorization_code with PKCE
curl -d grant_type=authorization_code -d client_id=app \
  -d client_secret=appsecret -d code=... -d redirect_uri=... \
  -d code_verifier=... http://localhost:8080/oauth2/token

# refresh_token (rotates the refresh token)
curl -d grant_type=refresh_token -d client_id=app -d client_secret=appsecret \
  -d refresh_token=... http://localhost:8080/oauth2/token
```

Access tokens contain `iss`, `sub`, `aud` (when an audience is requested),
`scope`, `azp`, `client_id`, `iat`, `exp` and `jti`.

## Known limitations

- Access tokens cannot be revoked before they expire: they are stateless JWTs
  verified through JWKS. Issue short-lived tokens if revocation matters.
- A failed authorization-code exchange consumes the code. This is deliberate
  brute-force protection for the PKCE verifier.
- The admin dashboard has no login rate limiting and is meant for local,
  short-lived development use.

## Development

```bash
python -m pytest tests
python -m ruff check basic_oauth2_server tests
python -m ruff format basic_oauth2_server tests
```

## License

MIT
