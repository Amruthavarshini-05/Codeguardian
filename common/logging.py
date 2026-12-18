"""Structured JSON logging with a correlation id (scan_id) that follows a request across
services, plus a secret-masking filter so tokens never reach Log Analytics."""
from __future__ import annotations

import contextvars
import json
import logging
import re
import sys

correlation_id: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")

_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"(?i)(password|secret|api[_-]?key|token)(\"?\s*[:=]\s*[\"']?)([^\s\"',]{6,})"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def mask_secrets(text: str) -> str:
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 3:
            out = pat.sub(lambda m: f"{m.group(1)}{m.group(2)}****", out)
        else:
            out = pat.sub(lambda m: m.group(0)[:4] + "****", out)
    return out


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "scan_id": correlation_id.get(),
            "msg": mask_secrets(record.getMessage()),
        }
        extra = getattr(record, "extra_fields", None)
        if extra:
            payload.update(extra)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


_configured = False


def get_logger(name: str) -> logging.Logger:
    global _configured
    if not _configured:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter())
        root = logging.getLogger("codeguardian")
        root.handlers = [handler]
        root.setLevel(logging.INFO)
        root.propagate = False
        _configured = True
    return logging.getLogger(f"codeguardian.{name}")


def log_event(logger: logging.Logger, msg: str, **fields: object) -> None:
    logger.info(msg, extra={"extra_fields": fields})
