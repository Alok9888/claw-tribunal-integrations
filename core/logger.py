"""Structured JSON logger for AWS CloudWatch with recursive secret redaction."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, TextIO

REDACTED_VALUE = "[REDACTED]"

# Normalized keys (lowercase, underscores converted to hyphens) that must always be redacted.
SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "cookie",
        "cookies",
        "set-cookie",
        "x-csrf-token",
        "csrf-token",
        "authorization",
        "proxy-authorization",
        "password",
        "passwd",
        "captcha-input",
        "captcha",
        "secret",
        "secret-value",
        "api-key",
        "x-api-key",
    }
)

MASKED_SESSION_KEYS: frozenset[str] = frozenset(
    {
        "session-id",
    }
)

# Defensive pattern for Drupal SSESS cookies leaked inside free-form strings.
_DRUPAL_COOKIE_PATTERN = re.compile(r"(SSESS[a-zA-Z0-9]+)=([^;\s\"']+)")


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("_", "-")


def mask_session_id(session_id: Any) -> str:
    """Mask a session identifier so logs retain correlation without exposing raw IDs."""
    if session_id is None:
        return ""
    raw = str(session_id)
    if not raw:
        return ""
    if len(raw) <= 4:
        return "***"
    if len(raw) <= 8:
        return f"{raw[:2]}***{raw[-2:]}"
    return f"{raw[:4]}***{raw[-4:]}"


def redact_sensitive(value: Any) -> Any:
    """Recursively redact sensitive keys and mask session_id values in arbitrary structures."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            norm = _normalize_key(key_str)
            if norm in SENSITIVE_KEYS:
                sanitized[key_str] = REDACTED_VALUE
            elif norm in MASKED_SESSION_KEYS:
                sanitized[key_str] = mask_session_id(v)
            else:
                sanitized[key_str] = redact_sensitive(v)
        return sanitized
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, tuple):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, str):
        return _DRUPAL_COOKIE_PATTERN.sub(rf"\1={REDACTED_VALUE}", value)
    return value


class _JsonCloudWatchFormatter(logging.Formatter):
    """Formats log records as single-line JSON with recursive redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive(record.getMessage()),
        }
        extra_fields = getattr(record, "structured_fields", None)
        if isinstance(extra_fields, dict) and extra_fields:
            payload["context"] = redact_sensitive(extra_fields)
        if record.exc_info:
            payload["exception"] = redact_sensitive(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=False)


class StructuredLogger:
    """Thin wrapper over Python logging emitting redacted JSON records."""

    def __init__(
        self,
        name: str = "claw-tribunal-integrations",
        level: str | None = None,
        stream: TextIO | None = None,
    ) -> None:
        self._logger = logging.getLogger(name)
        resolved_level = (level or os.environ.get("LOG_LEVEL", "INFO")).upper()
        self._logger.setLevel(getattr(logging, resolved_level, logging.INFO))
        self._logger.propagate = False

        if stream is not None:
            self._logger.handlers.clear()
            handler = logging.StreamHandler(stream)
            handler.setFormatter(_JsonCloudWatchFormatter())
            self._logger.addHandler(handler)
        elif not self._logger.handlers:
            handler = logging.StreamHandler(sys.stdout)
            handler.setFormatter(_JsonCloudWatchFormatter())
            self._logger.addHandler(handler)

    def _emit(self, level: int, message: str, **fields: Any) -> None:
        self._logger.log(level, message, extra={"structured_fields": fields})

    def debug(self, message: str, **fields: Any) -> None:
        self._emit(logging.DEBUG, message, **fields)

    def info(self, message: str, **fields: Any) -> None:
        self._emit(logging.INFO, message, **fields)

    def warning(self, message: str, **fields: Any) -> None:
        self._emit(logging.WARNING, message, **fields)

    def error(self, message: str, **fields: Any) -> None:
        self._emit(logging.ERROR, message, **fields)


def get_logger(
    name: str = "claw-tribunal-integrations",
    level: str | None = None,
    stream: TextIO | None = None,
) -> StructuredLogger:
    """Factory for a structured CloudWatch JSON logger."""
    return StructuredLogger(name=name, level=level, stream=stream)
