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
from pathlib import Path

from jws_algorithms import AsymmetricAlgorithm, SymmetricAlgorithm
from sqlalchemy.exc import SQLAlchemyError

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
from .logging_config import configure as configure_logging
from .utils import decode_prefixed_utf8


def _env(name: str) -> str | None:
    value = os.environ.get(name)
    return value if value else None


def _env_bool(name: str) -> bool:
    value = _env(name)
    return value is not None and value.lower() in ("1", "true", "yes", "on")


def _global_parent() -> argparse.ArgumentParser:
    """Global options that can also appear after a subcommand."""
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--db", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    parent.add_argument("--app-url", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    parent.add_argument("--app-key", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    parent.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help=argparse.SUPPRESS,
    )
    return parent


_GLOBAL_PARENT = _global_parent()


def _add_parser(subparsers, name: str, **kwargs):
    return subparsers.add_parser(name, parents=[_GLOBAL_PARENT], **kwargs)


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
    """Decode a secret argument; `-` reads one line from stdin.

    A stdin line that looks like an encoding prefix or an existing file is
    decoded normally; otherwise it is used literally (stdin is already a
    non-argv channel).
    """
    if value == "-":
        line = sys.stdin.readline().rstrip("\r\n")
        is_spec = (
            line.startswith(("base64:", "base64url:", "hex:", "0x", "-----"))
            or Path(line).is_file()
        )
        if is_spec:
            return decode_prefixed_utf8(line, allow_from_file=True)
        return line.encode("utf-8")
    return decode_prefixed_utf8(value, allow_from_file=True)


def _read_password(prompt: str) -> str:
    """Read a password: hidden prompt on a TTY, a stdin line otherwise."""
    if sys.stdin.isatty():
        try:
            password = getpass.getpass(prompt)
        except EOFError as error:
            raise ValueError("password input cancelled") from error
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise ValueError("password must not be empty")
    return password


def _print_table(headers: list[str], rows: list[list[str]]) -> None:
    """Print a plain-text table sized to its content."""
    widths = [
        max([len(headers[index]), *(len(row[index]) for row in rows)])
        for index in range(len(headers))
    ]
    print(
        " ".join(f"{header:<{widths[index]}}" for index, header in enumerate(headers))
    )
    print("-" * (sum(widths) + len(widths) - 1))
    for row in rows:
        print(" ".join(f"{value:<{widths[index]}}" for index, value in enumerate(row)))


def _help_page(topic: list[str]) -> str:
    for part in topic:
        if not part or any(
            character not in "abcdefghijklmnopqrstuvwxyz0123456789-"
            for character in part
        ):
            raise ValueError(f"invalid help topic: {part}")
    name = "-".join(topic) if topic else "overview"
    path = resources.files("basic_oauth2_server").joinpath("help", f"{name}.md")
    if not path.is_file():
        raise ValueError(
            f"no help page for '{' '.join(topic)}'; available topics: "
            + ", ".join(
                sorted(
                    entry.stem
                    for entry in resources.files("basic_oauth2_server")
                    .joinpath("help")
                    .iterdir()
                )
            )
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
        help="Application key (base64:, file path, or raw text) [env: APP_KEY]",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON where supported",
    )
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # serve command
    serve_parser = _add_parser(subparsers, "serve", help="Start the OAuth server")
    serve_parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase log verbosity: -v info, -vv debug, -vvv trace",
    )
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
        help="Token expiry in seconds (default: 3600) [env: OAUTH_TOKEN_EXPIRES_IN]",
    )
    serve_parser.add_argument(
        "--refresh-token-expires-in",
        type=int,
        default=None,
        help="Refresh token expiry in seconds (default: 2592000) [env: OAUTH_REFRESH_TOKEN_EXPIRES_IN]",
    )
    serve_parser.add_argument(
        "--rate-limit-per-minute",
        type=int,
        default=None,
        help="Requests per minute per IP (default: 20, 0 disables) [env: OAUTH_RATE_LIMIT_PER_MINUTE]",
    )
    serve_parser.add_argument(
        "--trust-all-proxies",
        action="store_true",
        default=_env_bool("OAUTH_TRUST_ALL_PROXIES"),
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
            help=f"{description} as id=secret,id2=secret2 (value: file path or base64:/hex: inline) [env: {env_name}]",
        )

    # clients command
    clients_parser = _add_parser(subparsers, "clients", help="Manage OAuth clients")
    clients_subparsers = clients_parser.add_subparsers(dest="clients_command")

    create_parser = _add_parser(
        clients_subparsers, "create", help="Create a new client"
    )
    create_parser.add_argument(
        "-i",
        "--id",
        "--client-id",
        dest="client_id",
        default=None,
        help="Client identifier (random UUID when omitted)",
    )
    create_parser.add_argument(
        "-t", "--title", dest="title", default=None, help="Display title"
    )
    create_parser.add_argument(
        "-s",
        "--client-secret",
        dest="client_secret",
        default=None,
        help="Client secret: file path, base64:/hex: inline, or - for stdin (generated if omitted)",
    )
    create_parser.add_argument(
        "-a",
        "--alg",
        "--algorithm",
        dest="algorithm",
        default="HS256",
        choices=[alg.name for alg in SymmetricAlgorithm]
        + [alg.name for alg in AsymmetricAlgorithm],
        help="JWT signing algorithm (default: HS256)",
    )
    create_parser.add_argument(
        "--public",
        action="store_true",
        help="Create a public PKCE client without a client-auth secret",
    )
    create_parser.add_argument(
        "--oidc",
        action="store_true",
        help="Enable OpenID Connect (requires an asymmetric algorithm and a redirect URI)",
    )
    create_parser.add_argument(
        "--skip-consent",
        action="store_true",
        help="Skip the consent screen (first-party applications)",
    )
    create_parser.add_argument(
        "-c",
        "--scope",
        dest="scopes",
        action="append",
        help="Allowed scope (repeatable)",
    )
    create_parser.add_argument(
        "-u",
        "--aud",
        "--audience",
        dest="audiences",
        action="append",
        help="Allowed audience (repeatable)",
    )
    create_parser.add_argument(
        "-r",
        "--redirect-uri",
        dest="redirect_uris",
        action="append",
        help="Allowed redirect URI (repeatable)",
    )

    _add_parser(clients_subparsers, "list", help="List all clients")
    delete_parser = _add_parser(clients_subparsers, "delete", help="Delete a client")
    delete_parser.add_argument("-d", "--client-id", required=True)

    # users command
    users_parser = _add_parser(subparsers, "users", help="Manage users")
    users_subparsers = users_parser.add_subparsers(dest="users_command")

    users_create = _add_parser(users_subparsers, "create", help="Create a new user")
    users_create.add_argument("-u", "--username", required=True)
    users_create.add_argument("-p", "--password", default=None)

    _add_parser(users_subparsers, "list", help="List all users")

    users_delete = _add_parser(users_subparsers, "delete", help="Delete a user")
    users_delete.add_argument("-u", "--username", required=True)

    users_update = _add_parser(
        users_subparsers, "update-password", help="Update a user's password"
    )
    users_update.add_argument("-u", "--username", required=True)
    users_update.add_argument("-p", "--password", default=None)

    # auth-codes command
    auth_codes_parser = _add_parser(
        subparsers, "auth-codes", help="Manage authorization codes"
    )
    auth_codes_subparsers = auth_codes_parser.add_subparsers(dest="auth_codes_command")
    _add_parser(auth_codes_subparsers, "prune", help="Delete expired codes")

    # config command
    config_parser = _add_parser(subparsers, "config", help="Inspect configuration")
    config_subparsers = config_parser.add_subparsers(dest="config_command")
    _add_parser(config_subparsers, "paths", help="Print XDG paths")
    _add_parser(config_subparsers, "show", help="Show the config file")
    _add_parser(config_subparsers, "init", help="Write a default config file")
    cleanup_parser = _add_parser(
        config_subparsers, "cleanup", help="Delete app database/config/state files"
    )
    cleanup_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Do not ask for confirmation",
    )

    # help command
    help_parser = _add_parser(subparsers, "help", help="Show detailed help pages")
    help_parser.add_argument("topic", nargs="*")

    parsed = parser.parse_args(args)

    if not parsed.command:
        parser.print_help()
        return 1

    if parsed.command == "help":
        try:
            print(_help_page(parsed.topic))
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        return 0

    paths = AppPaths.discover()
    read_only = parsed.command == "config" and parsed.config_command in (
        "paths",
        "show",
        "cleanup",
    )
    if not read_only:
        paths.ensure_dirs()
    config_invalid = False
    try:
        file_config = FileConfig.load(paths.config_file())
    except Exception as error:  # noqa: BLE001 - reported to the user
        if parsed.command == "config":
            print(
                f"warning: ignoring invalid configuration file: {error}",
                file=sys.stderr,
            )
            file_config = FileConfig()
            config_invalid = True
        else:
            print(f"Error: invalid config file: {error}", file=sys.stderr)
            return 1

    if parsed.app_key:
        os.environ["APP_KEY"] = parsed.app_key
    needs_app_key = parsed.command == "serve"
    if needs_app_key:
        ensure_app_key(paths)

    try:
        if parsed.command == "serve":
            return _cmd_serve(parsed, paths, file_config)
        if parsed.command == "clients":
            return _cmd_clients(parsed, paths, file_config)
        if parsed.command == "users":
            return _cmd_users(parsed, paths, file_config)
        if parsed.command == "auth-codes":
            return _cmd_auth_codes(parsed, paths, file_config)
        if parsed.command == "config":
            return _cmd_config(parsed, paths, file_config, config_invalid)
        if parsed.command == "help":
            print(_help_page(parsed.topic))
            return 0
    except (
        ValueError,
        FileNotFoundError,
        OSError,
        OverflowError,
        SQLAlchemyError,
    ) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


def _cmd_serve(args, paths: AppPaths, file_config: FileConfig) -> int:
    """Handle the 'serve' command."""
    from basic_oauth2_server.server import run_server

    log_level = configure_logging(args.verbose)
    host = _pick(args.host, file_config.host, "OAUTH_HOST", "127.0.0.1")
    port = _pick(args.port, file_config.port, "OAUTH_PORT", 8080, int)
    issuer_host = (
        "localhost"
        if host in ("0.0.0.0", "::")
        else f"[{host}]"
        if ":" in host
        else host
    )
    app_url = (
        _app_url(args, file_config, f"http://{issuer_host}:{port}").rstrip("/")
        or "http://localhost"
    )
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

    run_server(config, log_level=log_level)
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
        if args.oidc:
            if not args.redirect_uris:
                print(
                    "Error: --oidc requires at least one --redirect-uri",
                    file=sys.stderr,
                )
                return 1
            if algorithm.name.startswith("HS"):
                print(
                    "Error: --oidc requires an asymmetric signing algorithm",
                    file=sys.stderr,
                )
                return 1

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
                oidc=args.oidc,
                skip_consent=args.skip_consent,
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
                            "oidc": client.oidc,
                            "skip_consent": client.skip_consent,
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
        _print_table(
            [
                "Client ID",
                "Title",
                "Algorithm",
                "Public",
                "Scopes",
                "Audiences",
                "Redirect URIs",
                "Last used",
            ],
            [
                [
                    client.client_id,
                    client.title,
                    client.algorithm,
                    "yes" if client.is_public else "no",
                    client.scopes or "",
                    client.audiences or "",
                    client.redirect_uris or "",
                    client.last_used_at.strftime("%Y-%m-%d %H:%M")
                    if client.last_used_at
                    else "never",
                ]
                for client in clients
            ],
        )
        return 0

    if args.clients_command == "delete":
        init_db(db_path)
        with database.connect() as db:
            deleted = ClientRepository(db).delete(args.client_id)
        if deleted:
            if getattr(args, "json", False):
                print(
                    json.dumps({"deleted": True, "client_id": args.client_id}, indent=2)
                )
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
        _print_table(
            ["Username", "Created", "Updated"],
            [
                [
                    user.username,
                    user.created_at.strftime("%Y-%m-%d %H:%M"),
                    user.updated_at.strftime("%Y-%m-%d %H:%M"),
                ]
                for user in users
            ],
        )
        return 0

    if args.users_command == "delete":
        init_db(db_path)
        with database.connect() as db:
            deleted = UserRepository(db).delete(args.username)
        if deleted:
            if getattr(args, "json", False):
                print(
                    json.dumps({"deleted": True, "username": args.username}, indent=2)
                )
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
                print(
                    json.dumps({"updated": True, "username": args.username}, indent=2)
                )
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
        if getattr(args, "json", False):
            print(json.dumps({"pruned": deleted}, indent=2))
        else:
            print(f"Pruned {deleted} authorization code {noun}.")
        return 0
    return 0


def _cmd_config(
    args, paths: AppPaths, file_config: FileConfig, config_invalid: bool = False
) -> int:
    """Handle the 'config' command."""
    if not args.config_command:
        print("Usage: basic-oauth2-server config {paths,show,init,cleanup}")
        return 1
    if args.config_command == "paths":
        values = {
            "config_dir": str(paths.config_dir),
            "data_dir": str(paths.data_dir),
            "state_dir": str(paths.state_dir),
            "database": _db_path(args, file_config, paths),
            "config_file": str(paths.config_file()),
            "app_key": str(paths.app_key_file()),
        }
        if getattr(args, "json", False):
            print(json.dumps(values, indent=2))
            return 0
        print(f"config dir:  {values['config_dir']}")
        print(f"data dir:    {values['data_dir']}")
        print(f"state dir:   {values['state_dir']}")
        print(f"database:    {values['database']}")
        print(f"config file: {values['config_file']}")
        print(f"app key:     {values['app_key']}")
        return 0
    if args.config_command == "show":
        path = paths.config_file()
        contents = path.read_text() if path.exists() else None
        if getattr(args, "json", False):
            print(
                json.dumps(
                    {
                        "config_file": str(path),
                        "exists": contents is not None,
                        "contents": contents,
                        "effective_database": _db_path(args, file_config, paths),
                    },
                    indent=2,
                )
            )
            return 0
        print(f"Configuration file: {path}")
        if contents is not None:
            print(contents)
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
        if getattr(args, "json", False):
            print(
                json.dumps({"created": True, "config_file": str(paths.config_file())})
            )
        else:
            print(f"Wrote {paths.config_file()}")
        return 0
    if args.config_command == "cleanup":
        if config_invalid and not args.db:
            print(
                "Error: cannot clean up with an invalid configuration file; "
                "fix it or pass --db explicitly",
                file=sys.stderr,
            )
            return 1
        db_path = _db_path(args, file_config, paths)
        targets = sorted(
            {
                path
                for path in (
                    paths.config_file(),
                    Path(db_path),
                    Path(f"{db_path}-wal"),
                    Path(f"{db_path}-shm"),
                    paths.app_key_file(),
                    paths.state_dir / "server.json",
                )
                if path.is_file()
            }
        )
        json_output = getattr(args, "json", False)
        if not targets:
            if json_output:
                print(json.dumps({"removed": []}))
            else:
                print("Nothing to clean up.")
            return 0
        listing = sys.stderr if json_output else sys.stdout
        print("The following files will be deleted:", file=listing)
        for path in targets:
            print(f"  {path}", file=listing)
        if not args.yes:
            print("Continue? [y/N] ", end="", file=sys.stderr, flush=True)
            answer = sys.stdin.readline()
            if answer.strip().lower() not in ("y", "yes"):
                if json_output:
                    print(json.dumps({"removed": []}))
                else:
                    print("Aborted.")
                return 0
        removed: list[str] = []
        for path in targets:
            try:
                path.unlink()
                removed.append(str(path))
            except OSError as error:
                print(f"Could not remove '{path}': {error}", file=sys.stderr)
        for directory in (paths.config_dir, paths.data_dir, paths.state_dir):
            try:
                directory.rmdir()
            except OSError:
                pass
        if json_output:
            print(json.dumps({"removed": removed}))
        else:
            print(f"Removed {len(removed)} file(s).")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
