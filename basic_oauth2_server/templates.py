"""Minimal HTML pages, stored outside the code in ``templates/``."""

import html
from importlib import resources

_TEMPLATES = {"consent": "consent.html", "index": "index.html", "logout": "logout.html"}


def render(name: str, **context: str) -> str:
    """Render a template, escaping every context value."""
    try:
        filename = _TEMPLATES[name]
    except KeyError as error:
        raise ValueError(f"Unknown template '{name}'") from error
    template = (
        resources.files("basic_oauth2_server")
        .joinpath("templates", filename)
        .read_text(encoding="utf-8")
    )
    for key, value in context.items():
        template = template.replace(
            "{{" + key + "}}", html.escape(str(value), quote=True)
        )
    return template
