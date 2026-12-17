"""Logging with redaction. The code never logs sensitive values; the filter is a second layer of protection."""
from __future__ import annotations

import logging
import os
import re

_SECRET = re.compile(r"(?i)\b(password|passwd|secret|key|token|pin)\b\s*[=:]\s*\S+")


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = _SECRET.sub(lambda m: f"{m.group(1)}=***", record.getMessage())
        record.args = ()
        return True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"passmgr.{name}")


def configure() -> None:
    root = logging.getLogger("passmgr")
    if root.handlers:
        return
    handler = logging.StreamHandler()
    handler.addFilter(RedactFilter())
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(os.environ.get("PASSMGR_LOG_LEVEL", "WARNING").upper())
    root.propagate = False