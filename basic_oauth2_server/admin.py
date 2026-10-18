"""Server-rendered admin dashboard for managing OAuth clients and users."""

import base64
import hmac
import html
import secrets
from typing import Annotated

from fastapi import Depends, FastAPI, Form, HTTPException, Query
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from jws_algorithms import AsymmetricAlgorithm, SymmetricAlgorithm

from .config import AdminConfig
from .db import ClientRepository, UserRepository, database, init_db
from .jwt import get_algorithm, is_symmetric
from .utils import decode_prefixed_utf8

admin_security = HTTPBasic(auto_error=False)


def _escape(value: str | None) -> str:
    return html.escape(value or "")


def _split(value: str | None) -> list[str]:
    if not value:
        return []
    return [entry for entry in value.replace("\n", ",").split(",") if entry.strip()]


def create_admin_app(config: AdminConfig) -> FastAPI:
    """Create the FastAPI admin dashboard."""
    init_db(config.db_path)
    csrf_token = secrets.token_urlsafe(32)

    def require_admin(
        credentials: Annotated[
            HTTPBasicCredentials | None, Depends(admin_security)
        ] = None,
    ) -> None:
        if config.auth_user is None:
            return
        expected_password = config.auth_password or ""
        if (
            credentials is None
            or credentials.username != config.auth_user
            or not hmac.compare_digest(credentials.password, expected_password)
        ):
            raise HTTPException(
                status_code=401,
                detail="Admin authentication required",
                headers={"WWW-Authenticate": 'Basic realm="OAuth Admin"'},
            )

    def check_csrf(token: str | None) -> None:
        if not token or not hmac.compare_digest(token, csrf_token):
            raise HTTPException(status_code=403, detail="Invalid CSRF token")

    def redirect_message(message: str) -> RedirectResponse:
        from urllib.parse import quote

        return RedirectResponse(url=f"/?msg={quote(message)}", status_code=303)

    app = FastAPI(title="OAuth Admin Dashboard", docs_url=None, redoc_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "admin"}

    @app.get("/", response_class=HTMLResponse)
    def index(
        _: Annotated[None, Depends(require_admin)],
        msg: Annotated[str | None, Query()] = None,
    ) -> HTMLResponse:
        with database.connect() as db:
            clients = ClientRepository(db).list()
            users = UserRepository(db).list()

        client_rows = "".join(
            f"<tr><td>{_escape(client.client_id)}</td><td>{_escape(client.title)}</td>"
            f"<td>{_escape(client.algorithm)}</td><td>{_escape(client.scopes)}</td>"
            f"<td>{_escape(client.redirect_uris)}</td>"
            f"<td>{_escape(client.last_used_at.strftime('%Y-%m-%d %H:%M') if client.last_used_at else 'never')}</td>"
            '<td><form method="post" action="/clients/delete">'
            f'<input type="hidden" name="csrf_token" value="{csrf_token}">'
            f'<input type="hidden" name="client_id" value="{_escape(client.client_id)}">'
            '<button class="danger" type="submit">Delete</button></form></td></tr>'
            for client in clients
        )
        user_rows = "".join(
            f"<tr><td>{_escape(user.username)}</td>"
            f"<td>{_escape(user.created_at.strftime('%Y-%m-%d %H:%M'))}</td>"
            '<td><form method="post" action="/users/delete">'
            f'<input type="hidden" name="csrf_token" value="{csrf_token}">'
            f'<input type="hidden" name="username" value="{_escape(user.username)}">'
            '<button class="danger" type="submit">Delete</button></form></td></tr>'
            for user in users
        )
        algorithm_options = "".join(
            f'<option value="{algorithm.name}">{algorithm.name}</option>'
            for algorithm in list(SymmetricAlgorithm) + list(AsymmetricAlgorithm)
        )
        message = (
            f'<div class="message">{_escape(msg)}</div>' if msg else ""
        )
        body = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OAuth Admin Dashboard</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font-family: system-ui, sans-serif; margin: 0; padding: 2rem; max-width: 1100px; margin-inline: auto; }}
table {{ border-collapse: collapse; width: 100%; margin-block: 1rem; }}
th, td {{ text-align: left; padding: .4rem .6rem; border-bottom: 1px solid #8884; }}
form.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: .8rem; align-items: end; }}
label {{ display: flex; flex-direction: column; gap: .25rem; font-size: .9rem; }}
input, select, button {{ padding: .45rem .55rem; font: inherit; border-radius: 6px; border: 1px solid #8886; }}
button {{ cursor: pointer; background: #2563eb; color: white; border: none; }}
button.danger {{ background: #dc2626; }}
.message {{ padding: .7rem 1rem; border-radius: 8px; background: #2563eb22; border: 1px solid #2563eb66; white-space: pre-wrap; }}
section {{ margin-block: 2rem; }}
small {{ opacity: .75; }}
</style>
</head>
<body>
<h1>OAuth Admin Dashboard</h1>
<p><small>Server: {_escape(config.app_url)} &middot; Database: {_escape(config.db_path)}</small></p>
{message}
<section>
<h2>Clients</h2>
<table>
<thead><tr><th>Client ID</th><th>Title</th><th>Algorithm</th><th>Scopes</th><th>Redirect URIs</th><th>Last used</th><th></th></tr></thead>
<tbody>{client_rows}</tbody>
</table>
<h3>Create client</h3>
<form class="grid" method="post" action="/clients">
<input type="hidden" name="csrf_token" value="{csrf_token}">
<label>Client ID<input name="client_id" required placeholder="my-app"></label>
<label>Title<input name="title" placeholder="My Application"></label>
<label>Client secret<input name="client_secret" placeholder="empty = generate"></label>
<label>Algorithm<select name="algorithm">{algorithm_options}</select></label>
<label>Signing secret<input name="signing_secret" placeholder="empty = generate (HS*)"></label>
<label>Scopes<input name="scopes" placeholder="read,write"></label>
<label>Audiences<input name="audiences" placeholder="https://api.example.com"></label>
<label>Redirect URIs<textarea name="redirect_uris" rows="2"></textarea></label>
<label>Public client (PKCE, no secret)<input type="checkbox" name="public"></label>
<button type="submit">Create client</button>
</form>
</section>
<section>
<h2>Users</h2>
<table>
<thead><tr><th>Username</th><th>Created</th><th></th></tr></thead>
<tbody>{user_rows}</tbody>
</table>
<h3>Create user</h3>
<form class="grid" method="post" action="/users">
<input type="hidden" name="csrf_token" value="{csrf_token}">
<label>Username<input name="username" required placeholder="alice"></label>
<label>Password<input type="password" name="password" required></label>
<button type="submit">Create user</button>
</form>
<h3>Update password</h3>
<form class="grid" method="post" action="/users/password">
<input type="hidden" name="csrf_token" value="{csrf_token}">
<label>Username<input name="username" required></label>
<label>New password<input type="password" name="password" required></label>
<button type="submit">Update password</button>
</form>
</section>
</body>
</html>"""
        return HTMLResponse(body)

    @app.post("/clients")
    def create_client(
        _: Annotated[None, Depends(require_admin)],
        csrf_token: Annotated[str | None, Form()] = None,
        client_id: Annotated[str, Form()] = "",
        title: Annotated[str | None, Form()] = None,
        client_secret: Annotated[str | None, Form()] = None,
        algorithm: Annotated[str, Form()] = "HS256",
        signing_secret: Annotated[str | None, Form()] = None,
        scopes: Annotated[str | None, Form()] = None,
        audiences: Annotated[str | None, Form()] = None,
        redirect_uris: Annotated[str | None, Form()] = None,
        public: Annotated[str | None, Form()] = None,
    ) -> Response:
        check_csrf(csrf_token)
        if not client_id.strip():
            raise HTTPException(status_code=400, detail="client_id is required")
        algorithm_enum = get_algorithm(algorithm)
        is_public = public is not None

        secret_bytes: bytes | None = None
        if not is_public:
            secret_bytes = (
                decode_prefixed_utf8(client_secret, allow_from_file=True)
                if client_secret
                else secrets.token_bytes(32)
            )
        signing_bytes: bytes | None = None
        if is_symmetric(algorithm_enum):
            signing_bytes = (
                decode_prefixed_utf8(signing_secret, allow_from_file=True)
                if signing_secret
                else secrets.token_bytes(32)
            )

        with database.connect() as db:
            ClientRepository(db).create(
                client_id=client_id,
                client_secret=secret_bytes,
                algorithm=algorithm_enum,
                signing_secret=signing_bytes,
                scopes=_split(scopes) or None,
                audiences=_split(audiences) or None,
                redirect_uris=_split(redirect_uris) or None,
                title=title or None,
            )

        message = f"Created client '{client_id}'."
        if secret_bytes is not None:
            message += (
                "\nOAUTH_CLIENT_SECRET="
                + base64.b64encode(secret_bytes).decode()
            )
        if signing_bytes is not None:
            message += (
                f"\nJWT_ALGORITHM={algorithm_enum.name}"
                f'\nJWT_SECRET="hex:{signing_bytes.hex()}"'
            )
        return redirect_message(message)

    @app.post("/clients/delete")
    def delete_client(
        _: Annotated[None, Depends(require_admin)],
        csrf_token: Annotated[str | None, Form()] = None,
        client_id: Annotated[str, Form()] = "",
    ) -> Response:
        check_csrf(csrf_token)
        with database.connect() as db:
            deleted = ClientRepository(db).delete(client_id)
        message = (
            f"Deleted client '{client_id}'."
            if deleted
            else f"Client '{client_id}' not found."
        )
        return redirect_message(message)

    @app.post("/users")
    def create_user(
        _: Annotated[None, Depends(require_admin)],
        csrf_token: Annotated[str | None, Form()] = None,
        username: Annotated[str, Form()] = "",
        password: Annotated[str, Form()] = "",
    ) -> Response:
        check_csrf(csrf_token)
        with database.connect() as db:
            UserRepository(db).create(username, password)
        return redirect_message(f"Created user '{username}'.")

    @app.post("/users/delete")
    def delete_user(
        _: Annotated[None, Depends(require_admin)],
        csrf_token: Annotated[str | None, Form()] = None,
        username: Annotated[str, Form()] = "",
    ) -> Response:
        check_csrf(csrf_token)
        with database.connect() as db:
            deleted = UserRepository(db).delete(username)
        message = (
            f"Deleted user '{username}'."
            if deleted
            else f"User '{username}' not found."
        )
        return redirect_message(message)

    @app.post("/users/password")
    def update_password(
        _: Annotated[None, Depends(require_admin)],
        csrf_token: Annotated[str | None, Form()] = None,
        username: Annotated[str, Form()] = "",
        password: Annotated[str, Form()] = "",
    ) -> Response:
        check_csrf(csrf_token)
        with database.connect() as db:
            updated = UserRepository(db).update_password(username, password)
        message = (
            f"Updated password for '{username}'."
            if updated
            else f"User '{username}' not found."
        )
        return redirect_message(message)

    return app


def run_admin(config: AdminConfig) -> None:  # pragma: no cover
    """Run the admin dashboard standalone."""
    import uvicorn

    app = create_admin_app(config)
    uvicorn.run(app, host=config.host, port=config.port)
