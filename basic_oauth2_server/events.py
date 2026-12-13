"""Business event logging.

Every operator-relevant event is a named method on :class:`Events`. Call sites
use these methods instead of logging directly, so the event vocabulary, levels
and field conventions live in one place. Methods accept only non-secret
identifiers: never tokens, authorization codes, passwords or client secrets.

Low-level diagnostics (for example JWT claim checks) stay with the module that
owns them; this module is for events a user or operator would care about.
"""

import logging

_logger = logging.getLogger("basic_oauth2_server.events")


class Events:
    """The complete vocabulary of business events emitted by the server."""

    def server_initialized(self, *, db_path: str) -> None:
        _logger.info("event=server_initialized db=%s", db_path)

    def server_started(self, *, host: str, port: int) -> None:
        _logger.info("event=server_started host=%s port=%s", host, port)

    def server_stopped(self) -> None:
        _logger.info("event=server_stopped")

    def database_configured(self, *, db_path: str) -> None:
        _logger.info("event=database_configured db=%s", db_path)

    def database_reset(self) -> None:
        _logger.info("event=database_reset")

    def rate_limit_exceeded(
        self, *, ip: str, requests: int, window_seconds: int
    ) -> None:
        _logger.info(
            "event=rate_limit_exceeded ip=%s requests=%s window=%ss",
            ip,
            requests,
            window_seconds,
        )

    def rate_limit_capacity(self, *, ip: str, max_entries: int) -> None:
        _logger.warning(
            "event=rate_limit_capacity ip=%s max_entries=%s", ip, max_entries
        )

    def login_succeeded(self, *, username: str, client_id: str) -> None:
        _logger.info("event=login_succeeded user=%s client=%s", username, client_id)

    def login_failed(self, *, username: str, client_id: str) -> None:
        _logger.info("event=login_failed user=%s client=%s", username, client_id)

    def login_required(self, *, client_id: str) -> None:
        _logger.info("event=login_required client=%s", client_id)

    def login_rate_limited(self, *, client_id: str, ip: str) -> None:
        _logger.info("event=login_rate_limited client=%s ip=%s", client_id, ip)

    def consent_requested(self, *, username: str, client_id: str, scopes: str) -> None:
        _logger.debug(
            "event=consent_requested user=%s client=%s scopes=%s",
            username,
            client_id,
            scopes,
        )

    def consent_approved(self, *, username: str, client_id: str) -> None:
        _logger.info("event=consent_approved user=%s client=%s", username, client_id)

    def consent_denied(self, *, username: str, client_id: str) -> None:
        _logger.info("event=consent_denied user=%s client=%s", username, client_id)

    def consent_skipped(self, *, username: str, client_id: str) -> None:
        _logger.info("event=consent_skipped user=%s client=%s", username, client_id)

    def consent_confirmed(self, *, username: str, client_id: str) -> None:
        _logger.info("event=consent_confirmed user=%s client=%s", username, client_id)

    def consent_login_required(self) -> None:
        _logger.info("event=consent_login_required")

    def consent_login_failed(self, *, username: str, endpoint: str) -> None:
        _logger.info(
            "event=consent_login_failed user=%s endpoint=%s", username, endpoint
        )

    def consent_csrf_missing(self, *, username: str) -> None:
        _logger.warning("event=consent_csrf_missing user=%s", username)

    def consent_csrf_mismatch(self, *, username: str) -> None:
        _logger.warning("event=consent_csrf_mismatch user=%s", username)

    def consent_user_mismatch(self, *, username: str, token_user: str) -> None:
        _logger.warning(
            "event=consent_user_mismatch user=%s token_user=%s", username, token_user
        )

    def consent_token_issued(self, *, client_id: str, username: str) -> None:
        _logger.debug(
            "event=consent_token_issued client=%s user=%s", client_id, username
        )

    def consent_token_replayed(self, *, jti: str) -> None:
        _logger.warning("event=consent_token_replayed jti=%s", jti)

    def authorization_requested(
        self, *, client_id: str, response_type: str, scope: str, prompt: str
    ) -> None:
        _logger.info(
            "event=authorization_requested client=%s response_type=%s scope=%s prompt=%s",
            client_id,
            response_type,
            scope or "-",
            prompt or "-",
        )

    def authorization_code_issued(self, *, client_id: str, user_id: str) -> None:
        _logger.info(
            "event=authorization_code_issued client=%s user=%s", client_id, user_id
        )

    def authorization_code_consumed(self, *, client_id: str, user_id: str) -> None:
        _logger.info(
            "event=authorization_code_consumed client=%s user=%s", client_id, user_id
        )

    def authorization_code_invalid(self) -> None:
        _logger.debug("event=authorization_code_invalid")

    def token_requested(self, *, grant_type: str, client_id: str) -> None:
        _logger.debug(
            "event=token_requested grant_type=%s client=%s", grant_type, client_id
        )

    def token_issued(
        self,
        *,
        grant_type: str,
        client_id: str,
        user_id: str | None,
        scope: str | None,
    ) -> None:
        _logger.info(
            "event=token_issued grant_type=%s client=%s user=%s scope=%s",
            grant_type,
            client_id,
            user_id or "-",
            scope or "-",
        )

    def token_issue_failed(self, *, client_id: str, error: str) -> None:
        _logger.error("event=token_issue_failed client=%s error=%s", client_id, error)

    def refresh_token_issued(
        self, *, client_id: str, user_id: str, expires_in: int
    ) -> None:
        _logger.info(
            "event=refresh_token_issued client=%s user=%s expires_in=%ss",
            client_id,
            user_id,
            expires_in,
        )

    def refresh_token_consumed(self, *, client_id: str, user_id: str) -> None:
        _logger.info(
            "event=refresh_token_consumed client=%s user=%s", client_id, user_id
        )

    def refresh_token_reused(self, *, client_id: str, family_id: str) -> None:
        _logger.warning(
            "event=refresh_token_reused client=%s family=%s", client_id, family_id
        )

    def refresh_token_not_found(self) -> None:
        _logger.debug("event=refresh_token_not_found")

    def refresh_token_deleted(self, *, client_id: str) -> None:
        _logger.info("event=refresh_token_deleted client=%s", client_id)

    def authorization_codes_pruned(self, *, count: int) -> None:
        _logger.info("event=authorization_codes_pruned count=%s", count)

    def refresh_tokens_pruned(self, *, count: int) -> None:
        _logger.info("event=refresh_tokens_pruned count=%s", count)

    def token_introspected(self, *, client_id: str, active: bool) -> None:
        _logger.debug("event=token_introspected client=%s active=%s", client_id, active)

    def token_revocation_requested(self, *, client_id: str, hint: str) -> None:
        _logger.info(
            "event=token_revocation_requested client=%s hint=%s",
            client_id,
            hint or "-",
        )

    def token_revoked(self, *, client_id: str) -> None:
        _logger.info("event=token_revoked client=%s", client_id)

    def userinfo_requested(self, *, subject: str, client_id: str, scopes: str) -> None:
        _logger.info(
            "event=userinfo_requested subject=%s client=%s scopes=%s",
            subject,
            client_id,
            scopes or "-",
        )

    def client_created(self, *, client_id: str, algorithm: str) -> None:
        _logger.info(
            "event=client_created client=%s algorithm=%s", client_id, algorithm
        )

    def client_deleted(self, *, client_id: str) -> None:
        _logger.info("event=client_deleted client=%s", client_id)

    def client_not_found(self, *, client_id: str) -> None:
        _logger.debug("event=client_not_found client=%s", client_id)

    def client_last_used(self, *, client_id: str) -> None:
        _logger.debug("event=client_last_used client=%s", client_id)

    def user_created(self, *, username: str) -> None:
        _logger.info("event=user_created user=%s", username)

    def user_deleted(self, *, username: str) -> None:
        _logger.info("event=user_deleted user=%s", username)

    def user_not_found(self, *, username: str) -> None:
        _logger.debug("event=user_not_found user=%s", username)

    def password_updated(self, *, username: str) -> None:
        _logger.info("event=password_updated user=%s", username)

    def oauth_error(self, *, error: str, status: int, description: str) -> None:
        level = logging.ERROR if status >= 500 else logging.INFO
        _logger.log(
            level,
            "event=oauth_error error=%s status=%s description=%s",
            error,
            status,
            description,
        )

    def unexpected_error(self, *, message: str) -> None:
        _logger.error("event=unexpected_error message=%s", message)


events = Events()
