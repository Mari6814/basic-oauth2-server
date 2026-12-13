"""FastAPI OAuth server implementation."""

import hmac
import logging
import os
import secrets
import time
from collections.abc import Generator
from functools import lru_cache
from typing import Annotated, Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization
from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from jws_algorithms import SymmetricAlgorithm

from basic_oauth2_server import __version__
from basic_oauth2_server.config import ServerConfig
from basic_oauth2_server.events import events
from basic_oauth2_server.db import (
    Client,
    ClientRepository,
    DbSession,
    TokenRepository,
    UserRepository,
    database,
    init_db,
    verify_user_credentials,
)
from basic_oauth2_server.exceptions import (
    AuthorizationRedirectException,
    InvalidClientException,
    InvalidGrantException,
    InvalidRequestException,
    OAuth2Exception,
)
from basic_oauth2_server.jwks import build_jwks
from basic_oauth2_server.logging_config import TRACE
from basic_oauth2_server.jwt import (
    decode_jwt_without_verification,
    get_algorithm,
    verify_jwt,
)
from basic_oauth2_server.middleware import (
    RateLimitMiddleware,
    TokenCacheControlMiddleware,
)
from basic_oauth2_server.rate_limiter import RateLimiter
from basic_oauth2_server.csrf import CSRF_TTL_SECONDS, cookie_name
from basic_oauth2_server.templates import render
from basic_oauth2_server.utils import append_query_params

from .authorization_code_grant import (
    handle_authorization_code,
    handle_authorize,
    handle_authorize_confirm,
    handle_refresh_token,
)
from .client_credentials_grant import handle_client_credentials
from .consent_token import verify_consent_token

logger = logging.getLogger(__name__)

# TODO: Properly document why this is being used (optional client credentials as they can be provided otherwise as well?)
token_security = HTTPBasic(auto_error=False)
# TODO: Docmuent contrast to above one: These were the required client credentials? But what about required username/password for authentication? They should have explicit different HTTPBasic objects.
authorize_security = HTTPBasic(auto_error=False, realm="OAuth Authorization")


def _parse_prompts(prompt: str | None) -> list[str]:
    """Parse and validate the OIDC `prompt` query parameter."""
    values = (prompt or "").lower().split()
    for value in values:
        if value not in {"none", "login", "consent", "select_account"}:
            raise InvalidRequestException(f"unsupported prompt value: {value}")
    if "none" in values and len(values) > 1:
        raise InvalidRequestException(
            "prompt=none cannot be combined with other values"
        )
    return values


def _validate_code_challenge(code_challenge: str) -> None:
    valid = 43 <= len(code_challenge) <= 128 and all(
        character.isascii() and (character.isalnum() or character in "-._~")
        for character in code_challenge
    )
    if not valid:
        raise InvalidRequestException(
            "code_challenge must be 43-128 characters using only unreserved characters"
        )


def _login_required_redirect(
    client_repo: ClientRepository,
    client_id: str | None,
    redirect_uri: str | None,
    state: str | None,
):
    """Build a login_required redirect, validating the redirect target first."""
    if client_id is None:
        return HTTPException(status_code=400, detail="Missing client_id")
    if redirect_uri is None:
        return HTTPException(status_code=400, detail="Missing redirect_uri")
    client = client_repo.get(client_id)
    if client is None or redirect_uri not in client.get_redirect_uris_list():
        return HTTPException(status_code=400, detail="Invalid client or redirect_uri")
    return AuthorizationRedirectException(
        redirect_uri=redirect_uri,
        error="login_required",
        description="User authentication is required",
        state=state,
    )


def get_db() -> Generator[DbSession, None, None]:
    """Yield a database session wrapper for the request."""
    with database.connect() as db:
        logger.debug("FastAPI DB session acquired")
        yield db


def get_config(request: Request) -> ServerConfig:
    """Return the current application config."""
    return request.app.state.config


GetDb = Annotated[DbSession, Depends(get_db)]
ConfigDep = Annotated[ServerConfig, Depends(get_config)]


def get_client_repo(db: GetDb) -> ClientRepository:
    """Build a client repository for the current request."""
    return ClientRepository(db)


def get_user_repo(db: GetDb) -> UserRepository:
    """Build a user repository for the current request."""
    return UserRepository(db)


def get_token_repo(db: GetDb, config: ConfigDep) -> TokenRepository:
    """Build a token repository for the current request."""
    return TokenRepository(db, config)


ClientRepo = Annotated[ClientRepository, Depends(get_client_repo)]
UserRepo = Annotated[UserRepository, Depends(get_user_repo)]
TokenRepo = Annotated[TokenRepository, Depends(get_token_repo)]


_PAGE_HEADERS = {
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


def _bearer_error(status_code: int, error: str, description: str) -> JSONResponse:
    """Return an RFC 6750 bearer-token error response."""
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
        headers={"WWW-Authenticate": f'Bearer error="{error}"'},
    )


def _client_ip(request: Request, trust_all_proxies: bool) -> str:
    """Resolve the caller IP, honoring X-Forwarded-For only when trusted."""
    if trust_all_proxies:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _set_csrf_cookie(response: Response, value: str, secure: bool) -> None:
    response.set_cookie(
        cookie_name(secure),
        value,
        httponly=True,
        samesite="lax",
        max_age=CSRF_TTL_SECONDS,
        secure=secure,
        path="/",
    )


def _confirm_consent(claims, token_repo: TokenRepository) -> str:
    """Create an authorization code from verified consent claims."""
    return handle_authorize_confirm(
        client_id=claims.client_id,
        redirect_uri=claims.redirect_uri,
        code_challenge=claims.code_challenge,
        code_challenge_method=claims.code_challenge_method,
        scope=claims.scope.split() if claims.scope else None,
        audience=claims.audience,
        state=claims.state,
        username=claims.username,
        consent_jti=claims.jti,
        token_repo=token_repo,
        nonce=claims.nonce,
        auth_time=claims.auth_time,
    )


def create_app(config: ServerConfig) -> FastAPI:
    """Create the FastAPI application with the given configuration."""
    app = FastAPI(title="Basic OAuth Server", version=__version__)
    app.state.config = config
    app.state.login_limiter = RateLimiter(requests_per_minute=10)

    app.add_middleware(TokenCacheControlMiddleware)
    app.add_middleware(
        RateLimitMiddleware,
        trust_all_proxies=config.trust_all_proxies,
        requests_per_minute=config.rate_limit_per_minute,
    )
    init_db(config.db_path)
    jwks_document = build_jwks(config)
    well_known_document = {
        "issuer": config.app_url,
        "authorization_endpoint": f"{config.app_url}/authorize",
        "token_endpoint": f"{config.app_url}/oauth2/token",
        "jwks_uri": f"{config.app_url}/.well-known/jwks.json",
        "introspection_endpoint": f"{config.app_url}/oauth2/introspect",
        "revocation_endpoint": f"{config.app_url}/oauth2/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "client_credentials",
            "refresh_token",
        ],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
        "code_challenge_methods_supported": ["S256"],
        "introspection_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
        "revocation_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
    }
    events.server_initialized(db_path=str(config.db_path))

    @app.exception_handler(OAuth2Exception)
    async def oauth_exception_handler(
        _request: Request, exc: OAuth2Exception
    ) -> JSONResponse:
        if exc.status_code not in [401, 403]:
            events.oauth_error(
                error=exc.error,
                status=exc.status_code,
                description=exc.description or "",
            )
        return _render_oauth_error(
            exc.error, exc.description or "", status_code=exc.status_code
        )

    @app.exception_handler(AuthorizationRedirectException)
    async def authorization_redirect_handler(
        _request: Request, exc: AuthorizationRedirectException
    ) -> RedirectResponse:
        params = {"error": exc.error, "error_description": exc.description}
        if exc.state:
            params["state"] = exc.state
        return RedirectResponse(
            url=append_query_params(exc.redirect_uri, params),
            status_code=302,
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        events.unexpected_error(message=str(exc))
        return _render_oauth_error(
            "server_error", "An unexpected error occurred", status_code=500
        )

    @app.get("/.well-known/jwks.json")
    async def jwks_endpoint() -> JSONResponse:
        """Serve the JSON Web Key Set for configured asymmetric keys."""
        return JSONResponse(content=jwks_document)

    @app.get("/health")
    async def health_endpoint() -> JSONResponse:
        """Liveness probe."""
        return JSONResponse(content={"status": "ok"})

    @app.get("/.well-known/oauth-authorization-server")
    async def oauth_authorization_server_metadata_endpoint() -> JSONResponse:
        """Serve OAuth server metadata."""
        return JSONResponse(content=well_known_document)

    @app.get("/.well-known/openid-configuration")
    async def oidc_discovery_endpoint(app_config: ConfigDep) -> JSONResponse:
        """Serve OpenID Connect discovery metadata."""
        app_url = app_config.app_url
        signing_algorithms = app_config.signing_keys.asymmetric_algorithm_names()
        return JSONResponse(
            content={
                "issuer": app_url,
                "authorization_endpoint": f"{app_url}/authorize",
                "token_endpoint": f"{app_url}/oauth2/token",
                "userinfo_endpoint": f"{app_url}/oidc/userinfo",
                "jwks_uri": f"{app_url}/.well-known/jwks.json",
                "response_types_supported": ["code"],
                "grant_types_supported": [
                    "authorization_code",
                    "refresh_token",
                    "client_credentials",
                ],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": signing_algorithms,
                "scopes_supported": ["openid", "profile", "read", "write"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                    "none",
                ],
                "claims_supported": [
                    "sub",
                    "iss",
                    "aud",
                    "exp",
                    "iat",
                    "auth_time",
                    "nonce",
                    "at_hash",
                    "preferred_username",
                    "name",
                ],
                "code_challenge_methods_supported": ["S256"],
            }
        )

    @app.get("/oidc/userinfo")
    async def userinfo_endpoint(
        request: Request,
        app_config: ConfigDep,
        client_repo: ClientRepo,
    ) -> JSONResponse:
        """Return claims for a valid access token with the openid scope."""
        authorization = request.headers.get("authorization", "")
        if not authorization.lower().startswith("bearer "):
            return _bearer_error(401, "invalid_token", "Missing bearer token")
        token = authorization[7:].strip()
        decoded_token = decode_jwt_without_verification(token)
        if decoded_token is None:
            return _bearer_error(401, "invalid_token", "Malformed token")
        header, claims = decoded_token
        algorithm_name = header.get("alg")
        token_client_id = claims.get("client_id")
        if not isinstance(algorithm_name, str) or not isinstance(token_client_id, str):
            return _bearer_error(401, "invalid_token", "Missing client")
        client = client_repo.get(token_client_id)
        if client is None or client.algorithm != algorithm_name:
            return _bearer_error(401, "invalid_token", "Unknown client")
        try:
            algorithm = get_algorithm(client.algorithm)
        except ValueError:
            return _bearer_error(401, "invalid_token", "Unsupported algorithm")
        material = app_config.signing_keys.get(algorithm)
        if material is None:
            return _bearer_error(401, "invalid_token", "No signing key")
        verified = _verify_with_server_keys(app_config, algorithm, token)
        if verified is None:
            return _bearer_error(401, "invalid_token", "Invalid or expired token")
        scopes = str(verified.get("scope", "")).split()
        if "openid" not in scopes:
            return _bearer_error(
                403, "insufficient_scope", "The openid scope is required"
            )
        subject = verified.get("sub", "")
        events.userinfo_requested(
            subject=subject,
            client_id=token_client_id,
            scopes=" ".join(scopes),
        )
        content = {"sub": subject}
        if "profile" in scopes:
            content["preferred_username"] = subject
            content["name"] = subject
        return JSONResponse(content=content)

    @app.get("/authorize")
    async def authorize_endpoint(
        request: Request,
        user: Annotated[HTTPBasicCredentials | None, Depends(authorize_security)],
        app_config: ConfigDep,
        user_repo: UserRepo,
        client_repo: ClientRepo,
        token_repo: TokenRepo,
        response_type: Annotated[str | None, Query()] = None,
        client_id: Annotated[str | None, Query()] = None,
        redirect_uri: Annotated[str | None, Query()] = None,
        code_challenge: Annotated[str | None, Query()] = None,
        state: Annotated[str | None, Query()] = None,
        code_challenge_method: Annotated[str, Query()] = "S256",
        scope: Annotated[str | None, Query()] = None,
        audience: Annotated[str | None, Query()] = None,
        prompt: Annotated[str | None, Query()] = None,
        nonce: Annotated[str | None, Query()] = None,
    ) -> Response:
        """Validate an authorization request, returning consent or a redirect."""
        prompts = _parse_prompts(prompt)
        if response_type is None:
            raise InvalidRequestException("Missing response_type")
        if response_type != "code":
            raise InvalidRequestException(
                "Unsupported response_type (only 'code' is supported; the implicit flow is disabled)"
            )
        if client_id is None:
            raise InvalidRequestException("Missing client_id")
        if redirect_uri is None:
            raise InvalidRequestException("Missing redirect_uri")
        if code_challenge is None:
            raise InvalidRequestException("Missing code_challenge (PKCE is required)")
        _validate_code_challenge(code_challenge)

        events.authorization_requested(
            client_id=client_id,
            response_type=response_type,
            scope=scope or "",
            prompt=prompt or "",
        )
        logger.log(
            TRACE,
            "Authorization details: redirect_uri=%s code_challenge_method=%s audience=%s",
            redirect_uri,
            code_challenge_method,
            audience or "",
        )

        challenge = 'Basic realm="OAuth Authorization"'
        if "login" in prompts or "select_account" in prompts:
            challenge += ", stale=true"

        if user is None:
            events.login_required(client_id=client_id)
            if "none" in prompts:
                raise _login_required_redirect(
                    client_repo, client_id, redirect_uri, state
                )
            raise HTTPException(
                status_code=401,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": challenge},
            )

        # Basic auth is the login: only failed attempts consume the rate limit.
        if not verify_user_credentials(user_repo, user.username, user.password):
            events.login_failed(username=user.username, client_id=client_id)
            limiter: RateLimiter = request.app.state.login_limiter
            client_ip = _client_ip(request, app_config.trust_all_proxies)
            if limiter.is_rate_limited(client_ip):
                events.login_rate_limited(client_id=client_id, ip=client_ip)
                reset = limiter.get_reset_time(client_ip)
                raise HTTPException(
                    status_code=429,
                    detail="Too many login attempts",
                    headers={
                        "Retry-After": str(max(0, reset - int(time.time()))),
                        "X-RateLimit-Limit": str(limiter.requests_per_minute),
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(reset),
                    },
                )
            if "none" in prompts:
                raise _login_required_redirect(
                    client_repo, client_id, redirect_uri, state
                )
            raise HTTPException(
                status_code=401,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": challenge},
            )

        events.login_succeeded(username=user.username, client_id=client_id)
        consent_data = handle_authorize(
            authorized_username=user.username,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope.split() if scope else None,
            audience=audience,
            state=state,
            config=app_config,
            client_repo=client_repo,
            nonce=nonce,
        )

        client = client_repo.get(client_id)
        skip_consent = (
            client is not None and client.skip_consent and "consent" not in prompts
        )
        if skip_consent:
            events.consent_skipped(username=user.username, client_id=client_id)
            claims = verify_consent_token(
                consent_data["consent_token"], config=app_config
            )
            return RedirectResponse(
                _confirm_consent(claims, token_repo), status_code=302
            )
        if "none" in prompts:
            raise AuthorizationRedirectException(
                redirect_uri=redirect_uri,
                error="consent_required",
                description="User consent is required",
                state=state,
            )

        events.consent_requested(
            username=user.username,
            client_id=client_id,
            scopes=" ".join(consent_data["requested_scopes"]),
        )
        if "text/html" in request.headers.get("accept", "").lower():
            secure = app_config.app_url.startswith("https://")
            csrf = request.cookies.get(cookie_name(secure)) or secrets.token_urlsafe(32)
            response = HTMLResponse(
                render(
                    "consent",
                    csrf_token=csrf,
                    consent_token=consent_data["consent_token"],
                    user=consent_data["user"],
                    title=consent_data["title"],
                    client_id=consent_data["client_id"],
                    scopes=" ".join(consent_data["requested_scopes"]) or "basic",
                    redirect_uri=consent_data["redirect_uri"],
                ),
                headers=dict(_PAGE_HEADERS),
            )
            _set_csrf_cookie(response, csrf, secure)
            return response

        return JSONResponse(
            content={
                **consent_data,
                "confirm_url": f"{app_config.app_url}/authorize/confirm",
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/authorize/consent")
    async def authorize_consent(
        request: Request,
        user: Annotated[HTTPBasicCredentials | None, Depends(authorize_security)],
        app_config: ConfigDep,
        user_repo: UserRepo,
        token_repo: TokenRepo,
        csrf_token: Annotated[str, Form()],
        consent_token: Annotated[str, Form()],
        decision: Annotated[str, Form()],
    ) -> RedirectResponse:
        """Confirm or deny a consent form submitted from the HTML page."""
        if user is None:
            events.consent_login_required()
            raise HTTPException(
                status_code=401,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": 'Basic realm="OAuth Authorization"'},
            )
        if not verify_user_credentials(user_repo, user.username, user.password):
            events.consent_login_failed(username=user.username, endpoint="consent")
            raise HTTPException(
                status_code=401,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": 'Basic realm="OAuth Authorization"'},
            )
        secure = app_config.app_url.startswith("https://")
        csrf_cookie = request.cookies.get(cookie_name(secure))
        if csrf_cookie is None:
            events.consent_csrf_missing(username=user.username)
            raise HTTPException(status_code=403, detail="Missing CSRF cookie")
        if not hmac.compare_digest(csrf_token.encode(), csrf_cookie.encode()):
            events.consent_csrf_mismatch(username=user.username)
            raise HTTPException(status_code=403, detail="Invalid CSRF token")
        claims = verify_consent_token(consent_token, config=app_config)
        if claims.username != user.username:
            events.consent_user_mismatch(
                username=user.username, token_user=claims.username
            )
            raise HTTPException(status_code=403, detail="Consent user mismatch")
        if decision != "approve":
            events.consent_denied(username=claims.username, client_id=claims.client_id)
            target = append_query_params(
                claims.redirect_uri,
                {"error": "access_denied", "state": claims.state},
            )
            response = RedirectResponse(target, status_code=302)
        else:
            events.consent_approved(
                username=claims.username, client_id=claims.client_id
            )
            response = RedirectResponse(
                _confirm_consent(claims, token_repo), status_code=302
            )
        return response

    @app.post("/authorize/confirm")
    async def authorize_confirm(
        user: Annotated[HTTPBasicCredentials | None, Depends(authorize_security)],
        app_config: ConfigDep,
        user_repo: UserRepo,
        token_repo: TokenRepo,
        token: Annotated[str | None, Form()] = None,
        consent_token: Annotated[str | None, Form()] = None,
    ) -> RedirectResponse:
        """Create an authorization code from a consent token."""
        if user is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": 'Basic realm="OAuth Authorization"'},
            )
        token_value = token or consent_token
        if not token_value:
            raise InvalidRequestException("Missing consent token")

        if not verify_user_credentials(user_repo, user.username, user.password):
            events.consent_login_failed(username=user.username, endpoint="confirm")
            raise HTTPException(
                status_code=401,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": 'Basic realm="OAuth Authorization"'},
            )
        claims = verify_consent_token(token_value, config=app_config)
        if user.username != claims.username:
            raise HTTPException(
                status_code=403,
                detail="Forbidden: token user does not match authenticated user",
            )

        events.consent_confirmed(username=user.username, client_id=claims.client_id)
        return RedirectResponse(_confirm_consent(claims, token_repo), status_code=302)

    @app.post("/oauth2/token")
    async def token_endpoint(
        client_repo: ClientRepo,
        token_repo: TokenRepo,
        grant_type: Annotated[str | None, Form()] = None,
        client_id: Annotated[str | None, Form()] = None,
        client_secret: Annotated[str | None, Form()] = None,
        scope: Annotated[str | None, Form()] = None,
        audience: Annotated[str | None, Form()] = None,
        code: Annotated[str | None, Form()] = None,
        refresh_token: Annotated[str | None, Form()] = None,
        redirect_uri: Annotated[str | None, Form()] = None,
        code_verifier: Annotated[str | None, Form()] = None,
        client_credentials: Annotated[
            HTTPBasicCredentials | None, Depends(token_security)
        ] = None,
    ) -> JSONResponse:
        """OAuth 2.0 token endpoint supporting multiple grant types."""
        if not grant_type:
            raise InvalidRequestException("Missing required parameter: grant_type")

        # TODO: client_id and secret are both often passed to these other
        # methods. This should probably be refactored into a NewType and/or
        # AuthenticationService that handles the preliminary authentication of
        # the client. Though, the idea was that the server.py does not handle
        # anything besides routes, but because handling authentication has
        # become so common, it probably should be refactored.
        # Probably some `UnkownClient -> UnauthenticatedClient -> AuthenticatedClient -> Tokens` pipeline?
        effective_client_id = (
            client_credentials.username if client_credentials else client_id
        )
        effective_client_secret = (
            client_credentials.password if client_credentials else client_secret
        )
        if not effective_client_id:
            raise InvalidClientException(
                "Client authentication failed: missing client_id"
            )
        events.token_requested(grant_type=grant_type, client_id=effective_client_id)

        match grant_type:
            case "client_credentials":
                token_data = handle_client_credentials(
                    client_id=effective_client_id,
                    client_secret=effective_client_secret,
                    scope=scope,
                    audience=audience,
                    client_repo=client_repo,
                    token_repo=token_repo,
                )
            case "authorization_code":
                token_data = handle_authorization_code(
                    client_id=effective_client_id,
                    client_secret=effective_client_secret,
                    code=code,
                    redirect_uri=redirect_uri,
                    code_verifier=code_verifier,
                    client_repo=client_repo,
                    token_repo=token_repo,
                )
            case "refresh_token":
                token_data = handle_refresh_token(
                    client_id=effective_client_id,
                    client_secret=effective_client_secret,
                    refresh_token=refresh_token,
                    client_repo=client_repo,
                    token_repo=token_repo,
                )
            case _:
                raise InvalidGrantException("Unsupported grant_type")
        return JSONResponse(content=token_data)

    @app.post("/oauth2/introspect")
    async def introspect_endpoint(
        token: Annotated[str, Form()],
        client_repo: ClientRepo,
        app_config: ConfigDep,
        client_id: Annotated[str | None, Form()] = None,
        client_secret: Annotated[str | None, Form()] = None,
        client_credentials: Annotated[
            HTTPBasicCredentials | None, Depends(token_security)
        ] = None,
    ) -> JSONResponse:
        """Inspect the token to return its claims and status."""
        client = _authenticate_client(
            client_id=client_id,
            client_secret=client_secret,
            client_credentials=client_credentials,
            client_repo=client_repo,
        )
        claims = _get_active_token_claims(
            config=app_config,
            token=token,
            client_repo=client_repo,
            authenticated_client_id=client.client_id,
        )
        events.token_introspected(client_id=client.client_id, active=claims is not None)
        if claims is None:
            return JSONResponse(content={"active": False})
        return JSONResponse(content={"active": True, **claims})

    @app.post("/oauth2/revoke")
    async def revoke_endpoint(
        token: Annotated[str, Form()],
        client_repo: ClientRepo,
        token_repo: TokenRepo,
        token_type_hint: Annotated[str | None, Form()] = None,
        client_id: Annotated[str | None, Form()] = None,
        client_secret: Annotated[str | None, Form()] = None,
        client_credentials: Annotated[
            HTTPBasicCredentials | None, Depends(token_security)
        ] = None,
    ) -> JSONResponse:
        """Revoke a refresh token."""
        client = _authenticate_client(
            client_id=client_id,
            client_secret=client_secret,
            client_credentials=client_credentials,
            client_repo=client_repo,
        )
        events.token_revocation_requested(
            client_id=client.client_id, hint=token_type_hint or ""
        )
        if token_type_hint is not None and token_type_hint != "refresh_token":
            raise OAuth2Exception(
                "unsupported_token_type",
                "Only refresh_token revocation is supported",
                400,
            )

        if token_repo.refresh_token_client(token) == client.client_id:
            token_repo.delete_refresh_token(token)
            events.token_revoked(client_id=client.client_id)
        return JSONResponse(content={})

    return app


def _render_oauth_error(
    error: str, description: str, status_code: int = 400
) -> JSONResponse:
    """Return a JSON response according to what OAuth2 expects."""
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
        headers={"Cache-Control": "no-store"},
    )


def _validate_client_algorithms(config: ServerConfig) -> None:
    """Fail fast when a stored client needs a signing key that is not configured."""
    missing = []
    with database.connect() as db:
        for client in ClientRepository(db).list():
            algorithm = get_algorithm(client.algorithm)
            if config.signing_keys.get(algorithm) is None:
                missing.append(f"{client.client_id} ({algorithm.name})")
    if missing:
        raise ValueError(
            "Clients require signing keys that are not configured: "
            + ", ".join(missing)
            + "; provide the keys or use a separate --db"
        )


def run_server(
    config: ServerConfig, log_level: str = "warning"
) -> None:  # pragma: no cover
    """Run the OAuth server, recording the bound port in ``server.json``."""
    import json
    import socket
    import time
    from dataclasses import replace

    import uvicorn

    from basic_oauth2_server.config import AppPaths

    if config.signing_keys.is_empty():
        raise ValueError(
            "No signing keys configured; provide at least one key option "
            "(see `basic-oauth2-server help serve`)"
        )

    family = socket.AF_INET6 if ":" in config.host else socket.AF_INET
    sock = socket.create_server((config.host, config.port), family=family)
    actual_port = sock.getsockname()[1]
    if config.port == 0:
        config = replace(config, port=actual_port)
        parsed = urlparse(config.app_url)
        if parsed.port == 0:
            netloc = parsed.netloc.replace(":0", f":{actual_port}", 1)
            config = replace(config, app_url=parsed._replace(netloc=netloc).geturl())

    app = create_app(config)
    _validate_client_algorithms(config)

    paths = AppPaths.discover()
    paths.ensure_dirs()
    info_file = paths.state_dir / "server.json"
    info = {
        "pid": os.getpid(),
        "host": config.host,
        "port": config.port,
        "app_url": config.app_url,
        "db_path": config.db_path,
        "started_at": int(time.time()),
    }
    info_file.write_text(json.dumps(info, indent=2))
    os.chmod(info_file, 0o600)
    print(f"Starting OAuth server on http://{config.host}:{config.port}", flush=True)
    events.server_started(host=config.host, port=config.port)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=config.host,
            port=config.port,
            log_level=log_level,
        )
    )

    import signal

    def _cleanup_signal(signum: int, _frame: object) -> None:
        info_file.unlink(missing_ok=True)
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    previous_handlers = {
        sig: signal.signal(sig, _cleanup_signal)
        for sig in (signal.SIGTERM, signal.SIGINT)
    }
    try:
        server.run(sockets=[sock])
    finally:
        events.server_stopped()
        info_file.unlink(missing_ok=True)
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)


def _authenticate_client(
    client_id: str | None,
    client_secret: str | None,
    client_credentials: HTTPBasicCredentials | None,
    client_repo: ClientRepository,
) -> Client:
    """Authenticate a client using HTTP Basic auth or form credentials."""
    effective_client_id = (
        client_credentials.username if client_credentials else client_id
    )
    effective_client_secret = (
        client_credentials.password if client_credentials else client_secret
    )
    if not effective_client_id:
        raise InvalidClientException("Client authentication failed: missing client_id")

    client = client_repo.get(effective_client_id)
    if client is None:
        raise InvalidClientException("Client authentication failed")
    if client.is_public:
        return client
    if not effective_client_secret or not client.verify_client_secret(
        effective_client_secret
    ):
        raise InvalidClientException(
            "Client authentication failed (check the client secret)"
        )
    return client


def _get_active_token_claims(
    config: ServerConfig,
    token: str,
    client_repo: ClientRepository,
    authenticated_client_id: str,
) -> dict[str, Any] | None:
    """Return verified claims for an active token, or None when inactive."""
    decoded_token = decode_jwt_without_verification(token)
    if decoded_token is None:
        return None

    header, claims = decoded_token
    algorithm_name = header.get("alg")
    token_client_id = claims.get("client_id")
    if not isinstance(algorithm_name, str) or not isinstance(token_client_id, str):
        return None
    if token_client_id != authenticated_client_id:
        return None

    client = client_repo.get(token_client_id)
    if client is None or client.algorithm != algorithm_name:
        return None

    try:
        algorithm = get_algorithm(client.algorithm)
    except ValueError:
        return None

    material = config.signing_keys.get(algorithm)
    if material is None:
        return None
    return _verify_with_server_keys(config, algorithm, token)


@lru_cache(maxsize=64)
def _derive_public_key(private_key: bytes) -> Any:
    """Derive a public key object from PEM-encoded private key bytes."""
    loaded_private_key = serialization.load_pem_private_key(private_key, password=None)
    return loaded_private_key.public_key()


def _verify_with_server_keys(config: ServerConfig, algorithm, token: str):
    """Try every configured key of the algorithm family (key rotation)."""
    for material in config.signing_keys.all_for(algorithm):
        if isinstance(algorithm, SymmetricAlgorithm):
            verified = verify_jwt(
                token,
                algorithm=algorithm,
                secret=material.value,
                public_key=None,
                issuer=config.app_url,
            )
        else:
            try:
                public_key = _derive_public_key(material.value)
            except Exception:  # noqa: BLE001 - invalid key means an invalid token
                continue
            verified = verify_jwt(
                token,
                algorithm=algorithm,
                secret=None,
                public_key=public_key,
                issuer=config.app_url,
            )
        if verified is not None:
            return verified
    return None
