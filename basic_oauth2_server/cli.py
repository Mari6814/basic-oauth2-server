"""Command-line interface for basic-oauth2-server."""

import argparse
import base64
import getpass
import json
import os
import secrets
import sys
import uuid

from jws_algorithms import AsymmetricAlgorithm, SymmetricAlgorithm

from .config import AdminConfig, AppPaths, FileConfig, ServerConfig, ensure_app_key
from .db import (
    ClientRepository,
    TokenRepository,
    UserRepository,
    database,
    init_db,
)
from .jwt import get_algorithm, is_symmetric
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


def _write_private(path: str, contents: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(contents)
    os.chmod(path, 0o600)


def main(args: list[str] | None = None) -> int:
    """Main entry point for the CLI."""
    parser = argparse.ArgumentParser(
        prog="basic-oauth2-server",
        description="Basic OAuth 2.0 Authorization Server",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Path to SQLite database (default: XDG data directory) [env: OAUTH_DB_PATH]",
    )
    parser.add_argument(
        "--app-url",
        default=None,
        help="Issuer URL for JWT 'iss' claim (e.g., https://auth.example.com) [env: APP_URL]",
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
        help="Port (default: 8080) [env: OAUTH_PORT]",
    )
    serve_parser.add_argument(
        "--host",
        default=None,
        help="Host to bind to (default: 127.0.0.1) [env: OAUTH_HOST]",
    )
    serve_parser.add_argument(
        "--admin-port",
        type=int,
        default=None,
        help="Start the admin dashboard on this port as well [env: OAUTH_ADMIN_PORT]",
    )
    serve_parser.add_argument(
        "--admin-host",
        default=None,
        help="Admin dashboard host (default: 127.0.0.1) [env: OAUTH_ADMIN_HOST]",
    )
    serve_parser.add_argument(
        "--admin-auth-user",
        default=_env("OAUTH_ADMIN_AUTH_USER"),
        help="Admin dashboard basic-auth username [env: OAUTH_ADMIN_AUTH_USER]",
    )
    serve_parser.add_argument(
        "--admin-auth-password",
        default=_env("OAUTH_ADMIN_AUTH_PASSWORD"),
        help="Admin dashboard basic-auth password [env: OAUTH_ADMIN_AUTH_PASSWORD]",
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
        "--trust-proxy",
        action="store_true",
        default=_env("OAUTH_TRUST_PROXY") is not None,
        help="Trust X-Forwarded-For (only behind a proxy) [env: OAUTH_TRUST_PROXY]",
    )
    serve_parser.add_argument(
        "--rsa-private-key", default=_env("OAUTH_RSA_PRIVATE_KEY")
    )
    serve_parser.add_argument("--ec-p256-private-key", default=_env("OAUTH_EC_P256_PRIVATE_KEY"))
    serve_parser.add_argument("--ec-p384-private-key", default=_env("OAUTH_EC_P384_PRIVATE_KEY"))
    serve_parser.add_argument("--ec-p521-private-key", default=_env("OAUTH_EC_P521_PRIVATE_KEY"))
    serve_parser.add_argument("--eddsa-private-key", default=_env("OAUTH_EDDSA_PRIVATE_KEY"))
    serve_parser.add_argument("--rsa-key-id", default=_env("OAUTH_RSA_KEY_ID"))
    serve_parser.add_argument("--ec-p256-key-id", default=_env("OAUTH_EC_P256_KEY_ID"))
    serve_parser.add_argument("--ec-p384-key-id", default=_env("OAUTH_EC_P384_KEY_ID"))
    serve_parser.add_argument("--ec-p521-key-id", default=_env("OAUTH_EC_P521_KEY_ID"))
    serve_parser.add_argument("--eddsa-key-id", default=_env("OAUTH_EDDSA_KEY_ID"))

    serve_parser.add_argument("--create-default-client", action="store_true")
    serve_parser.add_argument("--default-client-id", default=_env("OAUTH_DEFAULT_CLIENT_ID"))
    serve_parser.add_argument(
        "--default-client-secret", default=_env("OAUTH_DEFAULT_CLIENT_SECRET")
    )
    serve_parser.add_argument(
        "--default-client-algorithm", default=_env("OAUTH_DEFAULT_CLIENT_ALGORITHM")
    )
    serve_parser.add_argument(
        "--default-client-signing-secret",
        default=_env("OAUTH_DEFAULT_CLIENT_SIGNING_SECRET"),
    )
    serve_parser.add_argument(
        "--default-client-scopes", action="append", default=None
    )
    serve_parser.add_argument(
        "--default-client-audiences", action="append", default=None
    )
    serve_parser.add_argument(
        "--default-client-redirect-uris", action="append", default=None
    )
    serve_parser.add_argument("-o", "--output", default=None)
    serve_parser.add_argument("--create-default-user", action="store_true")
    serve_parser.add_argument("--default-username", default=_env("OAUTH_DEFAULT_USERNAME"))
    serve_parser.add_argument(
        "--default-password", default=_env("OAUTH_DEFAULT_PASSWORD")
    )

    # clients command
    clients_parser = subparsers.add_parser("clients", help="Manage OAuth clients")
    clients_subparsers = clients_parser.add_subparsers(dest="clients_command")

    create_parser = clients_subparsers.add_parser("create", help="Create a new client")
    create_parser.add_argument(
        "-i", "--id", "--client-id", dest="client_id", default=None
    )
    create_parser.add_argument("-t", "--title", dest="title", default=None)
    create_parser.add_argument(
        "-s", "--client-secret", dest="client_secret", default=None
    )
    create_parser.add_argument(
        "-a",
        "--alg",
        "--algorithm",
        dest="algorithm",
        default="HS256",
        choices=[alg.name for alg in SymmetricAlgorithm]
        + [alg.name for alg in AsymmetricAlgorithm],
    )
    create_parser.add_argument("--signing-secret", dest="signing_secret", default=None)
    create_parser.add_argument(
        "--public",
        action="store_true",
        help="Create a public PKCE client without a client secret",
    )
    create_parser.add_argument("-c", "--scope", dest="scopes", action="append")
    create_parser.add_argument("-u", "--aud", "--audience", dest="audiences", action="append")
    create_parser.add_argument("-r", "--redirect-uri", dest="redirect_uris", action="append")
    create_parser.add_argument("-o", "--output", dest="output", default=None)

    clients_list_parser = clients_subparsers.add_parser("list", help="List all clients")
    clients_list_parser.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS
    )
    delete_parser = clients_subparsers.add_parser("delete", help="Delete a client")
    delete_parser.add_argument("-d", "--client-id", required=True)

    # users command
    users_parser = subparsers.add_parser("users", help="Manage users")
    users_subparsers = users_parser.add_subparsers(dest="users_command")

    users_create = users_subparsers.add_parser("create", help="Create a new user")
    users_create.add_argument("-u", "--username", required=True)
    users_create.add_argument("-p", "--password", default=None)

    users_list_parser = users_subparsers.add_parser("list", help="List all users")
    users_list_parser.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS
    )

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

    # admin command
    admin_parser = subparsers.add_parser("admin", help="Start the admin dashboard")
    admin_parser.add_argument("--port", type=int, default=None)
    admin_parser.add_argument("--host", default=None)
    admin_parser.add_argument("--auth-user", default=_env("OAUTH_ADMIN_AUTH_USER"))
    admin_parser.add_argument(
        "--auth-password", default=_env("OAUTH_ADMIN_AUTH_PASSWORD")
    )

    # config command
    config_parser = subparsers.add_parser("config", help="Inspect configuration")
    config_subparsers = config_parser.add_subparsers(dest="config_command")
    config_subparsers.add_parser("paths", help="Print XDG paths")
    config_subparsers.add_parser("show", help="Show the config file")
    config_subparsers.add_parser("init", help="Write a default config file")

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
    needs_app_key = (
        parsed.command in ("serve", "admin")
        or (
            parsed.command == "clients"
            and getattr(parsed, "clients_command", None) == "create"
        )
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
    if parsed.command == "admin":
        return _cmd_admin(parsed, paths, file_config)
    if parsed.command == "config":
        return _cmd_config(parsed, paths, file_config)
    return 0


def _output_client_env(
    output: str | None,
    lines: list[str],
    client_id: str,
    context: str,
) -> None:
    """Write client environment variables to stdout or a private file."""
    if output:
        _write_private(output, "\n".join(lines) + "\n")
        print(f"Wrote {len(lines)} variable(s) for {context} '{client_id}' to {output}")
    else:
        print(f"Environment variables for {context} '{client_id}':")
        print()
        for line in lines:
            print(f"\t{line}")


def _should_create_default_client(args) -> bool:
    return (
        args.create_default_client
        or _env("OAUTH_DEFAULT_CLIENT_ID") is not None
        or _env("OAUTH_DEFAULT_CLIENT_SECRET") is not None
    )


def _should_create_default_user(args) -> bool:
    return (
        args.create_default_user
        or _env("OAUTH_DEFAULT_USERNAME") is not None
        or _env("OAUTH_DEFAULT_PASSWORD") is not None
    )


def _ensure_default_client(args, db_path: str) -> None:
    """Create the default OAuth client if it does not already exist."""
    client_id = args.default_client_id or "default"
    init_db(db_path)
    algorithm = get_algorithm(args.default_client_algorithm or "HS256")

    if args.default_client_secret:
        client_secret_raw = decode_prefixed_utf8(
            args.default_client_secret, allow_from_file=True
        )
        generated_secret = False
    else:
        client_secret_raw = secrets.token_bytes(32)
        generated_secret = True

    signing_secret_raw: bytes | None = None
    generated_signing_secret = False
    if is_symmetric(algorithm):
        if args.default_client_signing_secret:
            signing_secret_raw = decode_prefixed_utf8(
                args.default_client_signing_secret, allow_from_file=True
            )
        else:
            signing_secret_raw = secrets.token_bytes(32)
            generated_signing_secret = True

    scopes = _flatten(args.default_client_scopes) or None
    audiences = _flatten(args.default_client_audiences) or None
    redirect_uris = args.default_client_redirect_uris or None

    with database.connect() as db:
        client_repo = ClientRepository(db)
        if client_repo.get(client_id) is not None:
            print(f"Default client '{client_id}' already exists, skipping.")
            return
        client_repo.create(
            client_id=client_id,
            client_secret=client_secret_raw,
            algorithm=algorithm,
            signing_secret=signing_secret_raw,
            scopes=scopes,
            audiences=audiences,
            redirect_uris=redirect_uris,
            title=None,
        )

    print(f"Created default client '{client_id}'")
    lines = [f"OAUTH_DEFAULT_CLIENT_ID={client_id}"]
    if generated_secret:
        lines.append(
            f"OAUTH_DEFAULT_CLIENT_SECRET={base64.b64encode(client_secret_raw).decode()}"
        )
    if is_symmetric(algorithm) and generated_signing_secret and signing_secret_raw:
        lines.append(f"JWT_ALGORITHM={algorithm.name}")
        lines.append(f'JWT_SECRET="hex:{signing_secret_raw.hex()}"')
    _output_client_env(args.output, lines, client_id, "default client")


def _ensure_default_user(args, db_path: str) -> None:
    """Create or update the default user."""
    username = args.default_username or "default"
    password = args.default_password or getpass.getpass(
        f"Password for default user '{username}': "
    )

    init_db(db_path)
    with database.connect() as db:
        user_repo = UserRepository(db)
        if user_repo.get(username) is None:
            user_repo.create(username, password)
            print(f"Created default user '{username}'")
        else:
            user_repo.update_password(username, password)
            print(f"Updated default user '{username}'")


def _cmd_serve(args, paths: AppPaths, file_config: FileConfig) -> int:
    """Handle the 'serve' command."""
    from basic_oauth2_server.server import run_server

    host = _pick(args.host, file_config.host, "OAUTH_HOST", "127.0.0.1")
    port = _pick(args.port, file_config.port, "OAUTH_PORT", 8080, int)
    app_url = _app_url(args, file_config, f"http://{host}:{port}")
    db_path = _db_path(args, file_config, paths)

    admin_host = _pick(
        args.admin_host, file_config.admin_host, "OAUTH_ADMIN_HOST", "127.0.0.1"
    )
    admin_port = _pick(
        args.admin_port, file_config.admin_port, "OAUTH_ADMIN_PORT", None, int
    )
    admin_auth_password = args.admin_auth_password
    if args.admin_auth_user and not admin_auth_password:
        admin_auth_password = getpass.getpass(
            f"Admin password for '{args.admin_auth_user}': "
        )
    admin_config = None
    if admin_port is not None:
        if admin_host == host and admin_port == port:
            raise ValueError("admin dashboard and OAuth server cannot share host and port")
        admin_config = AdminConfig(
            app_url=app_url,
            host=admin_host,
            port=admin_port,
            db_path=db_path,
            auth_user=args.admin_auth_user,
            auth_password=admin_auth_password,
        )

    config = ServerConfig(
        host=host,
        port=port,
        db_path=db_path,
        app_url=app_url,
        rsa_private_key=args.rsa_private_key,
        ec_p256_private_key=args.ec_p256_private_key,
        ec_p384_private_key=args.ec_p384_private_key,
        ec_p521_private_key=args.ec_p521_private_key,
        eddsa_private_key=args.eddsa_private_key,
        rsa_key_id=args.rsa_key_id,
        ec_p256_key_id=args.ec_p256_key_id,
        ec_p384_key_id=args.ec_p384_key_id,
        ec_p521_key_id=args.ec_p521_key_id,
        eddsa_key_id=args.eddsa_key_id,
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
        trust_proxy=args.trust_proxy,
    )

    if _should_create_default_client(args):
        _ensure_default_client(args, db_path)
    if _should_create_default_user(args):
        _ensure_default_user(args, db_path)

    print(f"Starting OAuth server on {config.host}:{config.port}")
    run_server(config, admin_config)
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
            client_secret = decode_prefixed_utf8(args.client_secret, allow_from_file=True)
            generated_secret = False
        else:
            client_secret = secrets.token_bytes(32)
            generated_secret = True

        if is_symmetric(algorithm):
            if args.signing_secret:
                signing_secret = decode_prefixed_utf8(
                    args.signing_secret, allow_from_file=True
                )
                generated_signing = False
            else:
                signing_secret = secrets.token_bytes(32)
                generated_signing = True
        else:
            signing_secret = None
            generated_signing = False

        init_db(db_path)
        with database.connect() as db:
            ClientRepository(db).create(
                client_id=client_id,
                client_secret=client_secret,
                algorithm=algorithm,
                signing_secret=signing_secret,
                scopes=_flatten(args.scopes) or None,
                audiences=_flatten(args.audiences) or None,
                redirect_uris=args.redirect_uris or None,
                title=args.title,
            )

        lines = [f"OAUTH_CLIENT_ID={client_id}"]
        if generated_secret and client_secret:
            lines.append(f"OAUTH_CLIENT_SECRET={base64.b64encode(client_secret).decode()}")
        if generated_signing and signing_secret:
            lines.append(f"JWT_ALGORITHM={algorithm.name}")
            lines.append(f'JWT_SECRET="hex:{signing_secret.hex()}"')
        if getattr(args, "json", False) and not args.output:
            print(
                json.dumps(
                    {
                        "client_id": client_id,
                        "public": args.public,
                        "client_secret": base64.b64encode(client_secret).decode()
                        if generated_secret and client_secret
                        else None,
                        "jwt_algorithm": algorithm.name
                        if generated_signing
                        else None,
                        "jwt_secret": f"hex:{signing_secret.hex()}"
                        if generated_signing and signing_secret
                        else None,
                    },
                    indent=2,
                )
            )
        else:
            _output_client_env(args.output, lines, client_id, "client")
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
        init_db(db_path)
        password = args.password or getpass.getpass("Password: ")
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
        password = args.password or getpass.getpass("New password: ")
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
            deleted = TokenRepository(db, ServerConfig(db_path=db_path)).prune_authorization_codes()
        noun = "row" if deleted == 1 else "rows"
        print(f"Pruned {deleted} authorization code {noun}.")
        return 0
    return 0


def _cmd_admin(args, paths: AppPaths, file_config: FileConfig) -> int:
    """Handle the 'admin' command."""
    from basic_oauth2_server.admin import run_admin

    host = _pick(args.host, file_config.admin_host, "OAUTH_ADMIN_HOST", "127.0.0.1")
    port = _pick(args.port, file_config.admin_port, "OAUTH_ADMIN_PORT", 8081, int)
    db_path = _db_path(args, file_config, paths)
    app_url = _app_url(args, file_config, "http://localhost:8080")

    auth_password = args.auth_password
    if args.auth_user and not auth_password:
        auth_password = getpass.getpass(f"Admin password for '{args.auth_user}': ")
    if bool(args.auth_user) != bool(auth_password):
        print(
            "Error: --auth-user and --auth-password must be provided together",
            file=sys.stderr,
        )
        return 1

    config = AdminConfig(
        app_url=app_url,
        host=host,
        port=port,
        db_path=db_path,
        auth_user=args.auth_user,
        auth_password=auth_password,
    )
    if config.auth_user:
        print(f"Starting admin dashboard on {config.host}:{config.port} (auth enabled)")
    else:
        print(
            f"Starting admin dashboard on {config.host}:{config.port} "
            "(no authentication - keep bound to localhost)"
        )
    init_db(config.db_path)
    run_admin(config)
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
