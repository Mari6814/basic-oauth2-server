# serve

Start the OAuth server.

```
basic-oauth2-server serve [OPTIONS]
```

## Examples

```bash
# HMAC signing key (id=secret entries, comma separated for multiple keys)
basic-oauth2-server serve --hs256-signing-secret dev=base64:c2lnbmtleQ==

# Rotate between two HMAC keys; the first one signs, both are accepted
basic-oauth2-server serve --hs256-signing-secret old=base64:...,new=base64:...

# RSA key from a file
basic-oauth2-server serve --rsa-key main=/etc/oauth/rsa-private.pem

# Random ports (read the real ones from server.json in the XDG state dir)
basic-oauth2-server serve --port 0

# Behind a proxy that sanitizes all X-Forwarded-* headers
basic-oauth2-server serve --trust-all-proxies
```

## Keys

Every key option takes `id=value` entries separated by commas. Values use the
secret protocol: `base64:`, `base64url:`, `hex:`/`0x`, inline PEM, or a file
path. The first key of a family signs; all asymmetric keys are published in
`/.well-known/jwks.json`.

- `--hs256-signing-secret` / `OAUTH_HS256_SIGNING_SECRETS`
- `--hs384-signing-secret` / `OAUTH_HS384_SIGNING_SECRETS`
- `--hs512-signing-secret` / `OAUTH_HS512_SIGNING_SECRETS`
- `--rsa-key` / `OAUTH_RSA_KEYS`
- `--ec-p256-key` / `OAUTH_EC_P256_KEYS`
- `--ec-p384-key` / `OAUTH_EC_P384_KEYS`
- `--ec-p521-key` / `OAUTH_EC_P521_KEYS`
- `--eddsa-key` / `OAUTH_EDDSA_KEYS`

## Notes

- `--app-url` must be the URL clients use to reach the server.
- The server refuses to start when a stored client uses an algorithm whose
  key family is not configured.
- `--trust-all-proxies` trusts `X-Forwarded-*` headers (currently
  `X-Forwarded-For` is used for rate limiting). Only enable it behind a proxy
  that overwrites/cleans those headers.
- The rate limit is a shared per-IP bucket across the sensitive endpoints. Set
  `--rate-limit-per-minute 0` for integration suites.
- `APP_KEY`: if unset, a key is generated and stored in the XDG state directory.
  Keep it; stored client secrets are bound to it.
- On `/authorize` the user authenticates with HTTP Basic auth. `prompt=none`
  redirects with `login_required` instead of challenging; `prompt=login`
  requires credentials and marks the challenge stale.
- Browsers (`Accept: text/html`) receive a minimal consent form after Basic
  auth. The form is protected by a double-submit CSRF cookie (`HttpOnly`,
  `SameSite=Lax`, and `Secure`/`__Host-` when served over HTTPS).
