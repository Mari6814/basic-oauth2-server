"""Command-line interface for basic-oauth2-server."""

import argparse
import base64
import getpass
import json
import os
import secrets
import sys
import uuid
from importlib import resources

from jws_algorithms import AsymmetricAlgorithm, SymmetricAlgorithm

from . import __version__
from .config import AppPaths, FileConfig, ServerConfig, SigningKeys, ensure_app_key
from .db import (
    ClientRepository,
    TokenRepository,
    UserRepository,
    database,
    init_db,
)
from .jwt import get_algorithm
from .utils import decode_prefixed_utf8


def _env(name: str) -> str | None:
    value = os.environ.get(name)
    return value if value else None


def _pick(cli_value, file_value, env_name: str, default=None, cast=None):
    """Resolve a value with CLI > config file > environment > default."""
    if cli_value is not None:
        return cli_value
    if file_value is not None:
        return file_value
    env_value = _env(env_name)
    if env_value is not None:
        return cast(env_value) if cast else env_value
    return default


def _db_path(args, file_config: FileConfig, paths: AppPaths) -> str:
    return str(
        _pick(
            getattr(args, "db", None),
            file_config.db_path,
            "OAUTH_DB_PATH",
            paths.db_path(),
        )
    )


def _app_url(args, file_config: FileConfig, default: str) -> str:
    return _pick(
        getattr(args, "app_url", None), file_config.app_url, "APP_URL", default
    )


def _flatten(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for value in values or []:
        for entry in value.replace(",", " ").split():
            if entry and entry not in out:
                out.append(entry)
    return out


def _read_secret_arg(value: str) -> bytes:
    """Decode a secret argument; `-` reads one line from stdin."""
    if value == "-":
        line = sys.stdin.readline().rstrip("\r\n")
        return decode_prefixed_utf8(line, allow_from_file=True)
    return decode_prefixed_utf8(value, allow_from_file=True)


def _read_password(prompt: str) -> str:
    """Read a password: hidden prompt on a TTY, a stdin line otherwise."""
    if sys.stdin.isatty():
        password = getpass.getpass(prompt)
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise ValueError("password must not be empty")
    return password


def _help_page(topic: list[str]) -> str:
    name = "-".join(topic) if topic else "overview"
    path = resources.files("basic_oauth2_server").joinpath("help", f"{name}.md")
    if not path.is_file():
        raise ValueError(
            f"no help page for '{' '.join(topic)}'; available topics: "
            + ", ".join(sorted(entry.stem for entry in resources.files(
                "basic_oauth2_server").joinpath("help").iterdir()))
        )
    return path.read_text(encoding="utf-8")


def main(args: list[str] | None = None) -> int:
    """Main entry point for the CLI."""
    parser = argparse.ArgumentParser(
        prog="basic-oauth2-server",
        description="Basic OAuth 2.0 Authorization Server",
    )
    parser.add_argument(
        "--version", action="version", version=f"basic-oauth2-server {__version__}"
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Path to SQLite database (default: XDG data directory) [env: OAUTH_DB_PATH]",
    )
    parser.add_argument(
        "--app-url",
        default=None,
        help="Issuer URL for JWT 'iss' claim [env: APP_URL]",
    )
    parser.add_argument(
        "--app-key",
        default=None,
        help="Application key (default: APP_KEY or a generated XDG state file)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON where supported",
    )
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # serve command
    serve_parser = subparsers.add_parser("serve", help="Start the OAuth server")
    serve_parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port (default: 8080, 0 = random) [env: OAUTH_PORT]",
    )
    serve_parser.add_argument(
        "--host",
        default=None,
        help="Host to bind to (default: 127.0.0.1) [env: OAUTH_HOST]",
    )
    serve_parser.add_argument(
        "--token-expires-in",
        type=int,
        default=None,
        help="Token expiry in seconds [env: OAUTH_TOKEN_EXPIRES_IN]",
    )
    serve_parser.add_argument(
        "--refresh-token-expires-in",
        type=int,
        default=None,
        help="Refresh token expiry in seconds [env: OAUTH_REFRESH_TOKEN_EXPIRES_IN]",
    )
    serve_parser.add_argument(
        "--rate-limit-per-minute",
        type=int,
        default=None,
        help="Requests per minute per IP (0 disables) [env: OAUTH_RATE_LIMIT_PER_MINUTE]",
    )
    serve_parser.add_argument(
        "--trust-all-proxies",
        action="store_true",
        default=_env("OAUTH_TRUST_ALL_PROXIES") is not None,
        help="Trust every X-Forwarded-* header (only behind a sanitizing proxy) "
        "[env: OAUTH_TRUST_ALL_PROXIES]",
    )
    for option, env_name, description in (
        ("--hs256-signing-secret", "OAUTH_HS256_SIGNING_SECRETS", "HMAC-SHA256 keys"),
        ("--hs384-signing-secret", "OAUTH_HS384_SIGNING_SECRETS", "HMAC-SHA384 keys"),
        ("--hs512-signing-secret", "OAUTH_HS512_SIGNING_SECRETS", "HMAC-SHA512 keys"),
        ("--rsa-key", "OAUTH_RSA_KEYS", "RSA keys"),
        ("--ec-p256-key", "OAUTH_EC_P256_KEYS", "ECDSA P-256 keys"),
        ("--ec-p384-key", "OAUTH_EC_P384_KEYS", "ECDSA P-384 keys"),
        ("--ec-p521-key", "OAUTH_EC_P521_KEYS", "ECDSA P-521 keys"),
        ("--eddsa-key", "OAUTH_EDDSA_KEYS", "Ed25519 keys"),
    ):
        serve_parser.add_argument(
            option,
            default=_env(env_name),
            help=f"{description} as id=secret,id2=secret2 [env: {env_name}]",
        )

    # clients command
    clients_parser = subparsers.add_parser("clients", help="Manage OAuth clients")
    clients_subparsers = clients_parser.add_subparsers(dest="clients_command")

    create_parser = clients_subparsers.add_parser("create", help="Create a new client")
    create_parser.add_argument("-i", "--id", "--client-id", dest="client_id", default=None)
    create_parser.add_argument("-t", "--title", dest="title", default=None)
    create_parser.add_argument("-s", "--client-secret", dest="client_secret", default=None)
    create_parser.add_argument(
        "-a",
        "--alg",
        "--algorithm",
        dest="algorithm",
        default="HS256",
        choices=[alg.name for alg in SymmetricAlgorithm]
        + [alg.name for alg in AsymmetricAlgorithm],
    )
    create_parser.add_argument(
        "--public",
        action="store_true",
        help="Create a public PKCE client without a client-auth secret",
    )
    create_parser.add_argument("-c", "--scope", dest="scopes", action="append")
    create_parser.add_argument("-u", "--aud", "--audience", dest="audiences", action="append")
    create_parser.add_argument("-r", "--redirect-uri", dest="redirect_uris", action="append")

    clients_list_parser = clients_subparsers.add_parser("list", help="List all clients")
    clients_list_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    delete_parser = clients_subparsers.add_parser("delete", help="Delete a client")
    delete_parser.add_argument("-d", "--client-id", required=True)

    # users command
    users_parser = subparsers.add_parser("users", help="Manage users")
    users_subparsers = users_parser.add_subparsers(dest="users_command")

    users_create = users_subparsers.add_parser("create", help="Create a new user")
    users_create.add_argument("-u", "--username", required=True)
    users_create.add_argument("-p", "--password", default=None)

    users_list_parser = users_subparsers.add_parser("list", help="List all users")
    users_list_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    users_delete = users_subparsers.add_parser("delete", help="Delete a user")
    users_delete.add_argument("-u", "--username", required=True)

    users_update = users_subparsers.add_parser(
        "update-password", help="Update a user's password"
    )
    users_update.add_argument("-u", "--username", required=True)
    users_update.add_argument("-p", "--password", default=None)

    # auth-codes command
    auth_codes_parser = subparsers.add_parser(
        "auth-codes", help="Manage authorization codes"
    )
    auth_codes_subparsers = auth_codes_parser.add_subparsers(dest="auth_codes_command")
    auth_codes_subparsers.add_parser("prune", help="Delete used and expired codes")

    # config command
    config_parser = subparsers.add_parser("config", help="Inspect configuration")
    config_subparsers = config_parser.add_subparsers(dest="config_command")
    config_subparsers.add_parser("paths", help="Print XDG paths")
    config_subparsers.add_parser("show", help="Show the config file")
    config_subparsers.add_parser("init", help="Write a default config file")

    # help command
    help_parser = subparsers.add_parser("help", help="Show detailed help pages")
    help_parser.add_argument("topic", nargs="*")

    parsed = parser.parse_args(args)

    if not parsed.command:
        parser.print_help()
        return 1

    paths = AppPaths.discover()
    paths.ensure_dirs()
    try:
        file_config = FileConfig.load(paths.config_file())
    except Exception as error:  # noqa: BLE001 - reported to the user
        print(f"Error: invalid config file: {error}", file=sys.stderr)
        return 1

    if parsed.app_key:
        os.environ["APP_KEY"] = parsed.app_key
    needs_app_key = parsed.command == "serve" or (
        parsed.command == "clients"
        and getattr(parsed, "clients_command", None) == "create"
    )
    if needs_app_key:
        ensure_app_key(paths)

    if parsed.command == "serve":
        return _cmd_serve(parsed, paths, file_config)
    if parsed.command == "clients":
        return _cmd_clients(parsed, paths, file_config)
    if parsed.command == "users":
        return _cmd_users(parsed, paths, file_config)
    if parsed.command == "auth-codes":
        return _cmd_auth_codes(parsed, paths, file_config)
    if parsed.command == "config":
        return _cmd_config(parsed, paths, file_config)
    if parsed.command == "help":
        try:
            print(_help_page(parsed.topic))
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        return 0
    return 0


def _cmd_serve(args, paths: AppPaths, file_config: FileConfig) -> int:
    """Handle the 'serve' command."""
    from basic_oauth2_server.server import run_server

    host = _pick(args.host, file_config.host, "OAUTH_HOST", "127.0.0.1")
    port = _pick(args.port, file_config.port, "OAUTH_PORT", 8080, int)
    app_url = _app_url(args, file_config, f"http://{host}:{port}")
    db_path = _db_path(args, file_config, paths)

    signing_keys = SigningKeys.from_values(
        hs256=args.hs256_signing_secret,
        hs384=args.hs384_signing_secret,
        hs512=args.hs512_signing_secret,
        rsa=args.rsa_key,
        ec_p256=args.ec_p256_key,
        ec_p384=args.ec_p384_key,
        ec_p521=args.ec_p521_key,
        eddsa=args.eddsa_key,
    )

    config = ServerConfig(
        host=host,
        port=port,
        db_path=db_path,
        app_url=app_url,
        signing_keys=signing_keys,
        token_expires_in=_pick(
            args.token_expires_in,
            file_config.token_expires_in,
            "OAUTH_TOKEN_EXPIRES_IN",
            3600,
            int,
        ),
        refresh_token_expires_in=_pick(
            args.refresh_token_expires_in,
            file_config.refresh_token_expires_in,
            "OAUTH_REFRESH_TOKEN_EXPIRES_IN",
            2592000,
            int,
        ),
        rate_limit_per_minute=_pick(
            args.rate_limit_per_minute,
            file_config.rate_limit_per_minute,
            "OAUTH_RATE_LIMIT_PER_MINUTE",
            20,
            int,
        ),
        trust_all_proxies=args.trust_all_proxies,
    )

    print(f"Starting OAuth server on {config.host}:{config.port}")
    run_server(config)
    return 0


def _cmd_clients(args, paths: AppPaths, file_config: FileConfig) -> int:
    """Handle the 'clients' command."""
    db_path = _db_path(args, file_config, paths)
    if not args.clients_command:
        print("Usage: basic-oauth2-server clients {create,list,delete}")
        return 1

    if args.clients_command == "create":
        algorithm = get_algorithm(args.algorithm)
        client_id = args.client_id or str(uuid.uuid4())

        if args.public:
            if args.client_secret:
                print(
                    "Error: --public cannot be combined with --client-secret",
                    file=sys.stderr,
                )
                return 1
            client_secret = None
            generated_secret = False
        elif args.client_secret:
            client_secret = _read_secret_arg(args.client_secret)
            generated_secret = False
        else:
            client_secret = secrets.token_bytes(32)
            generated_secret = True

        init_db(db_path)
        with database.connect() as db:
            ClientRepository(db).create(
                client_id=client_id,
                client_secret=client_secret,
                algorithm=algorithm,
                scopes=_flatten(args.scopes) or None,
                audiences=_flatten(args.audiences) or None,
                redirect_uris=args.redirect_uris or None,
                title=args.title,
            )

        if getattr(args, "json", False):
            print(
                json.dumps(
                    {
                        "client_id": client_id,
                        "public": args.public,
                        "client_secret": base64.b64encode(client_secret).decode()
                        if generated_secret
                        else None,
                        "algorithm": algorithm.name,
                    },
                    indent=2,
                )
            )
        else:
            print(f"Created client '{client_id}'")
            print(f"OAUTH_CLIENT_ID={client_id}")
            if generated_secret:
                print(f"OAUTH_CLIENT_SECRET={base64.b64encode(client_secret).decode()}")
            print(f"JWT_ALGORITHM={algorithm.name}")
            print(f"note: the server needs a key for {algorithm.name}")
        return 0

    if args.clients_command == "list":
        init_db(db_path)
        with database.connect() as db:
            clients = ClientRepository(db).list()
        if getattr(args, "json", False):
            print(
                json.dumps(
                    [
                        {
                            "client_id": client.client_id,
                            "title": client.title,
                            "algorithm": client.algorithm,
                            "public": client.is_public,
                            "scopes": client.get_scopes_list(),
                            "audiences": client.get_audiences_list(),
                            "redirect_uris": client.get_redirect_uris_list(),
                            "last_used_at": client.last_used_at.isoformat()
                            if client.last_used_at
                            else None,
                        }
                        for client in clients
                    ],
                    indent=2,
                )
            )
            return 0
        if not clients:
            print("No clients found.")
            return 0
        print(
            f"{'Client ID':<28} {'Algorithm':<10} {'Public':<7} {'Scopes':<16} {'Last used'}"
        )
        print("-" * 80)
        for client in clients:
            last_used = (
                client.last_used_at.strftime("%Y-%m-%d %H:%M")
                if client.last_used_at
                else "never"
            )
            print(
                f"{client.client_id:<28} {client.algorithm:<10} "
                f"{'yes' if client.is_public else 'no':<7} "
                f"{(client.scopes or ''):<16} {last_used}"
            )
        return 0

    if args.clients_command == "delete":
        init_db(db_path)
        with database.connect() as db:
            deleted = ClientRepository(db).delete(args.client_id)
        if deleted:
            if getattr(args, "json", False):
                print(json.dumps({"deleted": True, "client_id": args.client_id}, indent=2))
            else:
                print(f"Deleted client '{args.client_id}'")
            return 0
        print(f"Error: Client '{args.client_id}' not found", file=sys.stderr)
        return 1

    return 0


def _cmd_users(args, paths: AppPaths, file_config: FileConfig) -> int:
    """Handle the 'users' command."""
    db_path = _db_path(args, file_config, paths)
    if not args.users_command:
        print("Usage: basic-oauth2-server users {create,list,delete,update-password}")
        return 1

    if args.users_command == "create":
        password = args.password or _read_password("Password: ")
        init_db(db_path)
        with database.connect() as db:
            user_repo = UserRepository(db)
            if user_repo.get(args.username) is not None:
                print(f"Error: User '{args.username}' already exists", file=sys.stderr)
                return 1
            user_repo.create(args.username, password)
        if getattr(args, "json", False):
            print(json.dumps({"created": True, "username": args.username}, indent=2))
        else:
            print(f"Created user '{args.username}'")
        return 0

    if args.users_command == "list":
        init_db(db_path)
        with database.connect() as db:
            users = UserRepository(db).list()
        if getattr(args, "json", False):
            print(
                json.dumps(
                    [
                        {
                            "username": user.username,
                            "created_at": user.created_at.isoformat(),
                            "updated_at": user.updated_at.isoformat(),
                        }
                        for user in users
                    ],
                    indent=2,
                )
            )
            return 0
        if not users:
            print("No users found.")
            return 0
        print(f"{'Username':<32} {'Created'}")
        print("-" * 52)
        for user in users:
            print(f"{user.username:<32} {user.created_at.strftime('%Y-%m-%d %H:%M')}")
        return 0

    if args.users_command == "delete":
        init_db(db_path)
        with database.connect() as db:
            deleted = UserRepository(db).delete(args.username)
        if deleted:
            if getattr(args, "json", False):
                print(json.dumps({"deleted": True, "username": args.username}, indent=2))
            else:
                print(f"Deleted user '{args.username}'")
            return 0
        print(f"Error: User '{args.username}' not found", file=sys.stderr)
        return 1

    if args.users_command == "update-password":
        password = args.password or _read_password("New password: ")
        init_db(db_path)
        with database.connect() as db:
            updated = UserRepository(db).update_password(args.username, password)
        if updated:
            if getattr(args, "json", False):
                print(json.dumps({"updated": True, "username": args.username}, indent=2))
            else:
                print(f"Updated password for user '{args.username}'")
            return 0
        print(f"Error: User '{args.username}' not found", file=sys.stderr)
        return 1

    return 0


def _cmd_auth_codes(args, paths: AppPaths, file_config: FileConfig) -> int:
    """Handle the 'auth-codes' command."""
    if not args.auth_codes_command:
        print("Usage: basic-oauth2-server auth-codes {prune}")
        return 1
    if args.auth_codes_command == "prune":
        db_path = _db_path(args, file_config, paths)
        init_db(db_path)
        with database.connect() as db:
            deleted = TokenRepository(
                db, ServerConfig(db_path=db_path)
            ).prune_authorization_codes()
        noun = "row" if deleted == 1 else "rows"
        print(f"Pruned {deleted} authorization code {noun}.")
        return 0
    return 0


def _cmd_config(args, paths: AppPaths, file_config: FileConfig) -> int:
    """Handle the 'config' command."""
    if not args.config_command:
        print("Usage: basic-oauth2-server config {paths,show,init}")
        return 1
    if args.config_command == "paths":
        print(f"config dir:  {paths.config_dir}")
        print(f"data dir:    {paths.data_dir}")
        print(f"state dir:   {paths.state_dir}")
        print(f"database:    {_db_path(args, file_config, paths)}")
        print(f"config file: {paths.config_file()}")
        print(f"app key:     {paths.app_key_file()}")
        return 0
    if args.config_command == "show":
        path = paths.config_file()
        print(f"Configuration file: {path}")
        if path.exists():
            print(path.read_text())
        else:
            print("(does not exist; run `basic-oauth2-server config init`)")
        print(f"Effective database: {_db_path(args, file_config, paths)}")
        return 0
    if args.config_command == "init":
        try:
            FileConfig.write_default(paths.config_file())
        except FileExistsError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"Wrote {paths.config_file()}")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
