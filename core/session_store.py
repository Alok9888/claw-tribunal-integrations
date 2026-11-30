"""Stateless session cookie persistence for AWS Lambda invocations.

Session state MUST NEVER be stored in module-level globals. Each adapter instance
reads and persists cookies explicitly through a SessionStore implementation.
"""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from typing import Any


class SessionStore(ABC):
    """Abstract interface for externalized tribunal session cookie persistence."""

    @abstractmethod
    def load_cookies(self, session_id: str) -> dict[str, str]:
        """Return active cookies for session_id, or an empty dict if absent/expired."""

    @abstractmethod
    def save_cookies(
        self,
        session_id: str,
        cookies: dict[str, str],
        ttl_seconds: int = 1800,
    ) -> None:
        """Persist serialized cookies with a TTL expiration timestamp."""

    @abstractmethod
    def delete_session(self, session_id: str) -> None:
        """Delete any stored cookies for session_id."""


class InMemorySessionStore(SessionStore):
    """Instance-scoped in-memory session store for sandbox mode and unit tests."""

    def __init__(self, clock: Any | None = None) -> None:
        self._entries: dict[str, tuple[dict[str, str], int]] = {}
        self._clock = clock or time.time

    def load_cookies(self, session_id: str) -> dict[str, str]:
        if not session_id:
            return {}
        record = self._entries.get(session_id)
        if record is None:
            return {}
        cookies, expires_at = record
        if int(self._clock()) >= expires_at:
            self._entries.pop(session_id, None)
            return {}
        return dict(cookies)

    def save_cookies(
        self,
        session_id: str,
        cookies: dict[str, str],
        ttl_seconds: int = 1800,
    ) -> None:
        if not session_id:
            raise ValueError("session_id must be a non-empty string")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        expires_at = int(self._clock()) + int(ttl_seconds)
        self._entries[session_id] = (dict(cookies), expires_at)

    def delete_session(self, session_id: str) -> None:
        self._entries.pop(session_id, None)


class DynamoDBSessionStore(SessionStore):
    """AWS DynamoDB session store storing serialized cookies and an epoch `ttl` attribute."""

    def __init__(
        self,
        table_name: str,
        dynamodb_client: Any | None = None,
        clock: Any | None = None,
    ) -> None:
        if not table_name:
            raise ValueError("table_name is required for DynamoDBSessionStore")
        self._table_name = table_name
        self._client = dynamodb_client
        self._clock = clock or time.time

    @property
    def client(self) -> Any:
        if self._client is None:
            import boto3

            self._client = boto3.client("dynamodb")
        return self._client

    def load_cookies(self, session_id: str) -> dict[str, str]:
        if not session_id:
            return {}
        response = self.client.get_item(
            TableName=self._table_name,
            Key={"session_id": {"S": session_id}},
            ConsistentRead=True,
        )
        item = response.get("Item")
        if not item:
            return {}

        ttl_attr = item.get("ttl", {}).get("N")
        if ttl_attr is not None and int(self._clock()) >= int(ttl_attr):
            # DynamoDB TTL deletion is asynchronous; enforce strict expiry on read.
            return {}

        raw_cookies = item.get("cookies_json", {}).get("S", "{}")
        parsed = json.loads(raw_cookies)
        if not isinstance(parsed, dict):
            return {}
        return {str(k): str(v) for k, v in parsed.items()}

    def save_cookies(
        self,
        session_id: str,
        cookies: dict[str, str],
        ttl_seconds: int = 1800,
    ) -> None:
        if not session_id:
            raise ValueError("session_id must be a non-empty string")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")

        now_epoch = int(self._clock())
        ttl_epoch = now_epoch + int(ttl_seconds)
        self.client.put_item(
            TableName=self._table_name,
            Item={
                "session_id": {"S": session_id},
                "cookies_json": {"S": json.dumps(cookies, sort_keys=True)},
                "updated_at": {"N": str(now_epoch)},
                "ttl": {"N": str(ttl_epoch)},
            },
        )

    def delete_session(self, session_id: str) -> None:
        if not session_id:
            return
        self.client.delete_item(
            TableName=self._table_name,
            Key={"session_id": {"S": session_id}},
        )
