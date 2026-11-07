# Basic OAuth 2.0 Authorization Server

## Why this exists

Sometimes you just need a quick and easy way to spin up an OAuth 2.0
authorization server for testing, development or prototyping. I built this to
get more familiar with the OAuth 2.0 spec and to have a simple tool for local
development that I actually understand, because I wrote it. There is no
frontend: users authenticate with HTTP Basic auth directly on `/authorize`, and
clients can be confidential (PKCE + client secret) or public (PKCE only).

## Installation

```bash
pip install basic-oauth2-server
# or install the CLI in an isolated environment:
uv tool install basic-oauth2-server
```

## Quickstart

```bash
# 1. Create a user. The password is read from stdin (or prompted on a terminal).
#    In scripts: printf 'secret\n' | basic-oauth2-server users create --username alice
basic-oauth2-server users create --username alice

# 2. Create a client. The client secret is generated and printed once.
basic-oauth2-server clients create --client-id app \
  --scope read --redirect-uri http://localhost:8080/callback
#    export the printed value:
export OAUTH_CLIENT_SECRET=...

# 3. Start the server with at least one signing key.
basic-oauth2-server serve --hs256-signing-secret dev=base64:c2lnbmtleQ==

# 4. Request a token (use the OAUTH_CLIENT_SECRET printed in step 2).
curl http://localhost:8080/oauth2/token \
  -u "app:$OAUTH_CLIENT_SECRET" \
  -d grant_type=client_credentials \
  -d scope=read
```

For the authorization-code flow, open `/authorize` with the user's Basic
credentials, confirm the returned consent token, then exchange the code at
`/oauth2/token` with the PKCE verifier.

## CLI overview

```
basic-oauth2-server <command> [options]

  serve       Start the OAuth server
  clients     Create, list and delete clients
  users       Create, list, delete and update users
  auth-codes  Prune stored authorization codes
  config      Inspect XDG paths and the config file
  help        Detailed help pages for every command
```

Use `basic-oauth2-server help [command] [subcommand]` for detailed pages with
examples, or `basic-oauth2-server <command> --help` for the generated flag
reference. Global options: `--db`, `--app-url`, `--app-key`, `--json`.

## HTTP API

| Endpoint | Method | Description |
| --- | --- | --- |
| `/authorize` | GET | Validate an authorization request (Basic auth user) |
| `/authorize/confirm` | POST | Exchange a consent token for an authorization code |
| `/oauth2/token` | POST | `client_credentials`, `authorization_code`, `refresh_token` |
| `/oauth2/introspect` | POST | Inspect an access token (owner client only) |
| `/oauth2/revoke` | POST | Revoke a refresh token |
| `/.well-known/jwks.json` | GET | Public signing keys |
| `/.well-known/oauth-authorization-server` | GET | Authorization server metadata |
| `/health` | GET | Liveness probe |

### `/authorize` and `prompt`

The user authenticates with HTTP Basic auth. Supported `prompt` values:

- `none`: never show a challenge; missing/invalid credentials redirect with
  `error=login_required` (and `state`). Cannot be combined with other values.
- `login` / `select_account`: require credentials for this request; a missing
  header yields `401` with `stale=true`.
- `consent`: accepted; consent is always required.
- Anything else: `400 invalid_request`.

`/authorize` returns JSON with the validated parameters, a signed consent
token and `confirm_url`. Posting `token` (or `consent_token`) to
`/authorize/confirm` with the same Basic auth returns a `302` with `code` and
`state`.

Access tokens contain `iss`, `sub`, `aud` (when an audience is requested),
`scope`, `azp`, `client_id`, `iat`, `exp` and `jti`.

## Secret values

Options that take secrets (client secrets, signing keys, private keys) use:

| Form | Meaning |
| --- | --- |
| `base64:<value>` | Inline standard base64 (padding optional) |
| `base64url:<value>` | Inline URL-safe base64 |
| `hex:<value>` / `0x<value>` | Inline hexadecimal |
| `-----BEGIN ...` | Inline PEM |
| `-` | Read one line from stdin (client secret options) |
| anything else | **File path** containing the raw secret |

Plain inline text is not accepted, and there is no `@` prefix: file paths are
the default so shell autocompletion works. Secret files are read verbatim;
use `printf` rather than `echo` if the trailing newline matters.
`APP_KEY` accepts `base64:...`, a file path, or raw text of at least 32 bytes.
Passwords are literal strings.

Signing keys are configured as `id=value` entries:

```bash
--hs256-signing-secret key1=base64:secret,key2=base64:secret2
--rsa-key id1=/path/to/key1.pem,id2=base64:...
```

The first key of a family signs; all asymmetric keys are published through
JWKS. Environment fallbacks use the plural names
(`OAUTH_HS256_SIGNING_SECRETS`, `OAUTH_RSA_KEYS`, `OAUTH_EC_P256_KEYS`,
`OAUTH_EC_P384_KEYS`, `OAUTH_EC_P521_KEYS`, `OAUTH_EDDSA_KEYS`).

## XDG storage

| Purpose | Location |
| --- | --- |
| Config file (`config.toml`) | `$XDG_CONFIG_HOME/basic-oauth2-server/` |
| SQLite database | `$XDG_DATA_HOME/basic-oauth2-server/oauth.db` |
| Generated app key, server info | `$XDG_STATE_HOME/basic-oauth2-server/` |

`OAUTH_CONFIG_DIR`, `OAUTH_DATA_DIR` and `OAUTH_STATE_DIR` override the
directories. Configuration precedence is **CLI flag > config file >
environment variable > default**.

When `APP_KEY` is not provided, a key is generated, stored with `0600`
permissions in the state directory and printed once. Losing or changing
`APP_KEY` makes existing stored client secrets unusable.

## Notes

- `--trust-all-proxies` trusts every `X-Forwarded-*` header (currently
  `X-Forwarded-For` is used for rate limiting). Only enable it behind a proxy
  that sanitizes those headers.
- The rate limit is one shared per-IP bucket across the sensitive endpoints;
  `--rate-limit-per-minute 0` disables it.
- Access tokens cannot be revoked before expiry (that is the point of JWKS
  verification in other services). A failed authorization-code exchange
  consumes the code as PKCE brute-force protection.

## Development

```bash
python -m pytest tests
python -m ruff check basic_oauth2_server tests
```

## License

MIT
