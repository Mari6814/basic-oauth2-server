# basic-oauth2-server

A lightweight OAuth 2.0 authorization server for local development and
integration tests.

## Typical setup

1. Create a user. The password is read from stdin (or prompted on a terminal):
   `basic-oauth2-server users create --username alice`
2. Create a client. Secrets are generated and printed:
   `basic-oauth2-server clients create --client-id app --scope read --redirect-uri http://localhost:8080/callback`
3. Start the server with at least one signing key:
   `basic-oauth2-server serve --hs256-signing-secret dev=base64:...`

## Commands

- `serve` - start the OAuth server
- `clients` - create, list and delete clients
- `users` - create, list, delete and update users
- `auth-codes` - prune stored authorization codes
- `config` - inspect XDG paths and the config file
- `help` - show these detailed pages

Run `basic-oauth2-server help <command> [subcommand]` for details, or
`basic-oauth2-server <command> --help` for the generated flag reference.
