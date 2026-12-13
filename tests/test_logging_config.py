"""Tests for the serve log-level mapping and output sanitizing."""

import logging

from basic_oauth2_server.logging_config import (
    TRACE,
    _SanitizingFormatter,
    level_for_verbosity,
)


def test_default_is_warning():
    assert level_for_verbosity(0) == logging.WARNING


def test_verbose_levels():
    assert level_for_verbosity(1) == logging.INFO
    assert level_for_verbosity(2) == logging.DEBUG
    assert level_for_verbosity(3) == TRACE
    assert level_for_verbosity(10) == TRACE


def test_formatter_strips_control_characters():
    formatter = _SanitizingFormatter("%(message)s")
    record = logging.LogRecord(
        "test", logging.INFO, __file__, 1, "line one\nline two", (), None
    )
    assert formatter.format(record) == "line one line two"
