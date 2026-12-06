# clients create

Create an OAuth client. Secrets are generated when omitted and printed once.

```
basic-oauth2-server clients create [OPTIONS]
```

## Examples

```bash
# Confidential client; client secret is generated and printed
basic-oauth2-server clients create --client-id app --scope read --scope write

# Public PKCE client (no client-auth secret)
basic-oauth2-server clients create --client-id spa --public \
  --redirect-uri http://localhost:3000/callback

# Provide the secret inline or from a file (default is a file path)
basic-oauth2-server clients create --client-id web --client-secret base64:czNjcmV0
basic-oauth2-server clients create --client-id web --client-secret ./client-secret.txt
```

Use `--client-secret -` to read the secret from stdin.

`--oidc` enables OpenID Connect for the client. It requires at least one
`--redirect-uri` and an asymmetric `--algorithm` (RS*, PS*, ES* or EdDSA).

`--skip-consent` marks a first-party client: the authorization endpoint
redirects with a code immediately instead of showing the consent form.

The client's `--algorithm` selects which server signing key family is needed
(HS256, RS256, ES256, EdDSA, ...). Start the server with the matching key.
