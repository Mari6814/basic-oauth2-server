"""Double-submit CSRF cookie for the consent form.

A random token is stored in an ``HttpOnly`` cookie and embedded in the form.
The consent POST succeeds only when both values match. The signed consent
token already prevents replay, so no server-side session is needed.
"""

CSRF_COOKIE = "oauth_csrf"
SECURE_CSRF_COOKIE = "__Host-oauth_csrf"
CSRF_TTL_SECONDS = 600


def cookie_name(secure: bool) -> str:
    """Cookie name appropriate for the deployment."""
    return SECURE_CSRF_COOKIE if secure else CSRF_COOKIE
