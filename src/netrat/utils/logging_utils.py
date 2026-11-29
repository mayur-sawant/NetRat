"""Logging setup: concise console output plus a full per-session log file."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

LOGGER_NAME = "netrat"


def setup_logging(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG)
    if not any(getattr(h, "_netrat_console", False) for h in logger.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("[%(levelname).1s] %(message)s"))
        handler._netrat_console = True  # type: ignore[attr-defined]
        logger.addHandler(handler)
    for h in logger.handlers:
        if getattr(h, "_netrat_console", False):
            h.setLevel(logging.DEBUG if verbose else logging.INFO)
    return logger


def attach_session_log(session_dir: Path) -> logging.Handler:
    """Write every log record (DEBUG and above) to <session_dir>/pipeline.log."""
    logger = logging.getLogger(LOGGER_NAME)
    handler = logging.FileHandler(session_dir / "pipeline.log", encoding="utf-8")
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    return handler


def detach_handler(handler: logging.Handler) -> None:
    logging.getLogger(LOGGER_NAME).removeHandler(handler)
    handler.close()


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}")
