"""Persistent CLI logging."""

from __future__ import annotations

import logging
import os
from io import TextIOWrapper
from logging.handlers import RotatingFileHandler, SysLogHandler

from oyst_core import __version__, uq_diag
from oyst_core.config import data_dir

LOG_PATH = data_dir() / "oyst-cli.log"
MAX_BYTES = 5 * 1024 * 1024


class PrivateRotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler whose (re)opened log files are always mode 0600."""

    def _open(self) -> TextIOWrapper:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.baseFilename, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        return open(fd, "a", encoding=self.encoding, errors=self.errors)  # noqa: SIM115


def setup_logging(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("oyst-cli")
    if logger.handlers:
        return logger
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    handler = PrivateRotatingFileHandler(LOG_PATH, maxBytes=MAX_BYTES, backupCount=3)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)
    try:
        os.chmod(LOG_PATH, 0o600)
    except OSError:
        pass
    # Every part's warnings, in uQ's format (uq_diag.py); an error nothing caught leaves a record.
    uq_diag.init("oyst-cli", __version__, logging.WARNING)
    return logger


def _journal_handler(program: str) -> SysLogHandler | None:
    """Writes to the journal, whatever stderr is. None on a system without one."""
    try:
        handler = SysLogHandler("/dev/log", facility=SysLogHandler.LOG_USER)
    except OSError:
        return None
    handler.ident = f"{program}: "
    handler.append_nul = False
    handler.setLevel(logging.WARNING)
    handler.setFormatter(logging.Formatter("%(message)s"))
    return handler


def log_to_journal(program: str = "oyst-cli") -> bool:
    """For the backend the window starts, whose stderr is a file: problems go to the journal too,
    where uQ's Settings › Problems reads them. False when there is no journal, or stderr is it."""
    handler = None if uq_diag.is_journal() else _journal_handler(program)
    if handler:
        logging.getLogger().addHandler(handler)
    return handler is not None


def journal_problem(program: str, message: str) -> None:
    """One problem to the journal, from a program whose stderr may belong to whoever started it."""
    if uq_diag.is_journal():
        uq_diag.problem(program, message)
        return
    handler = _journal_handler(program)
    if handler:
        handler.emit(logging.LogRecord(program, logging.WARNING, "", 0, message, None, None))
        handler.close()
