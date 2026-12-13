"""Tests for the serve log-level mapping."""

import logging

from basic_oauth2_server.logging_config import TRACE, level_for_verbosity


def test_default_is_warning():
    assert level_for_verbosity(0) == logging.WARNING


def test_verbose_levels():
    assert level_for_verbosity(1) == logging.INFO
    assert level_for_verbosity(2) == logging.DEBUG
    assert level_for_verbosity(3) == TRACE
    assert level_for_verbosity(10) == TRACE
