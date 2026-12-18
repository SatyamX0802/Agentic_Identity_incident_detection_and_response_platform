"""Structured JSON logging with secret-safe field filtering."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

REDACTED_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "secret",
        "client_secret",
        "token",
        "csrf_token",
        "session_token",
        "authorization",
        "cookie",
        "set-cookie",
        "api_key",
    }
)


def _sanitize_value(key: str, value: Any) -> Any:
    if key.lower() in REDACTED_KEYS:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: _sanitize_value(str(k), v) for k, v in value.items()}
    return value


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON compatible with Google Cloud Logging."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "severity": record.levelname,
            "component": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "structured", None)
        if isinstance(extra, dict):
            for k, v in extra.items():
                if v is not None:
                    payload[k] = _sanitize_value(str(k), v)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Configure root application logger with structured JSON output to stdout."""
    logger = logging.getLogger("aiir")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredJsonFormatter())
    logger.addHandler(handler)
    logger.propagate = False


def log_event(
    logger: logging.Logger,
    level: int,
    message: str,
    *,
    request_id: str | None = None,
    correlation_id: str | None = None,
    case_id: str | None = None,
    operation: str | None = None,
    result: str | None = None,
    **fields: Any,
) -> None:
    """Emit a structured log record with standard operational metadata."""
    structured = {
        "request_id": request_id,
        "correlation_id": correlation_id,
        "case_id": case_id,
        "operation": operation,
        "result": result,
        **fields,
    }
    logger.log(level, message, extra={"structured": structured})
