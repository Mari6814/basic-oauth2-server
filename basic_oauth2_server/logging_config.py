"""Logging configuration shared by the CLI and server modules."""

import logging
import sys

TRACE = 5
logging.addLevelName(TRACE, "TRACE")

_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"


def level_for_verbosity(verbosity: int) -> int:
    """Map repeated ``-v`` flags to a logging level."""
    if verbosity <= 0:
        return logging.WARNING
    if verbosity == 1:
        return logging.INFO
    if verbosity == 2:
        return logging.DEBUG
    return TRACE


def configure(verbosity: int) -> str:
    """Configure stderr logging and return the matching uvicorn level name."""
    level = level_for_verbosity(verbosity)
    logging.basicConfig(level=level, format=_FORMAT, stream=sys.stderr, force=True)
    logging.getLogger().setLevel(level)
    return logging.getLevelName(level).lower()
