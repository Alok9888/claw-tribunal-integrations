"""Secrets retrieval abstraction supporting AWS Secrets Manager and sandbox mocks."""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from typing import Any


class SecretsProvider(ABC):
    """Abstract provider for portal credentials and configuration secrets."""

    @abstractmethod
    def get_secret(self, secret_id: str | None = None) -> dict[str, Any]:
        """Retrieve a secret payload as a dictionary."""

    def get_value(
        self,
        key: str,
        default: str | None = None,
        secret_id: str | None = None,
    ) -> str | None:
        """Fetch an individual string key from the secret payload."""
        secret_map = self.get_secret(secret_id=secret_id)
        value = secret_map.get(key)
        if value is None:
            return default
        return str(value)


class SandboxSecretsProvider(SecretsProvider):
    """Offline secrets provider backed by explicit mock values and environment variables."""

    def __init__(
        self,
        values: dict[str, Any] | None = None,
        env_prefix: str = "NCLT_",
    ) -> None:
        self._values = dict(values or {})
        self._env_prefix = env_prefix

    def get_secret(self, secret_id: str | None = None) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for env_key, env_val in os.environ.items():
            if env_key.startswith(self._env_prefix):
                normalized = env_key[len(self._env_prefix) :].lower()
                merged[normalized] = env_val
        merged.update(self._values)
        return merged


class AWSSecretsManagerProvider(SecretsProvider):
    """Live secrets provider backed by boto3 AWS Secrets Manager."""

    def __init__(
        self,
        default_secret_arn: str,
        secrets_client: Any | None = None,
    ) -> None:
        if not default_secret_arn:
            raise ValueError("default_secret_arn is required for AWSSecretsManagerProvider")
        self._default_secret_arn = default_secret_arn
        self._client = secrets_client

    @property
    def client(self) -> Any:
        if self._client is None:
            import boto3

            self._client = boto3.client("secretsmanager")
        return self._client

    def get_secret(self, secret_id: str | None = None) -> dict[str, Any]:
        target_id = secret_id or self._default_secret_arn
        response = self.client.get_secret_value(SecretId=target_id)
        secret_string = response.get("SecretString")
        if not secret_string:
            return {}
        try:
            parsed = json.loads(secret_string)
            if isinstance(parsed, dict):
                return parsed
            return {"value": parsed}
        except json.JSONDecodeError:
            return {"value": secret_string}
