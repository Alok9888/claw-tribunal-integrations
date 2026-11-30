"""Binary artifact storage abstraction for large PDF order downloads."""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from typing import Any
from urllib.parse import quote


DEFAULT_PRESIGNED_EXPIRY_SECONDS = 300


class ArtifactStorage(ABC):
    """Abstract interface for persisting oversized binary artifacts and issuing download URLs."""

    @abstractmethod
    def put_artifact(
        self,
        key: str,
        data: bytes,
        content_type: str = "application/pdf",
        expires_in: int = DEFAULT_PRESIGNED_EXPIRY_SECONDS,
    ) -> dict[str, Any]:
        """Store raw artifact bytes and return metadata including a short-lived download URL."""


class SandboxArtifactStorage(ArtifactStorage):
    """Instance-scoped local mock artifact store for sandbox mode and offline tests."""

    def __init__(self, bucket_name: str = "sandbox-nclt-artifacts") -> None:
        self.bucket_name = bucket_name
        self.objects: dict[str, bytes] = {}
        self.metadata: dict[str, dict[str, Any]] = {}

    def put_artifact(
        self,
        key: str,
        data: bytes,
        content_type: str = "application/pdf",
        expires_in: int = DEFAULT_PRESIGNED_EXPIRY_SECONDS,
    ) -> dict[str, Any]:
        clean_key = key.lstrip("/")
        sha256 = hashlib.sha256(data).hexdigest()
        self.objects[clean_key] = data
        presigned_url = (
            f"https://{self.bucket_name}.s3.sandbox.local/{quote(clean_key)}"
            f"?X-Amz-Expires={int(expires_in)}&X-Sandbox-Sha256={sha256[:16]}"
        )
        record = {
            "bucket": self.bucket_name,
            "key": clean_key,
            "content_type": content_type,
            "size_bytes": len(data),
            "sha256": sha256,
            "expires_in_seconds": int(expires_in),
            "download_url": presigned_url,
        }
        self.metadata[clean_key] = record
        return dict(record)


class S3ArtifactStorage(ArtifactStorage):
    """AWS S3 artifact storage using put_object + generate_presigned_url (ExpiresIn=300)."""

    def __init__(
        self,
        bucket_name: str,
        key_prefix: str = "orders/",
        s3_client: Any | None = None,
    ) -> None:
        if not bucket_name:
            raise ValueError("bucket_name is required for S3ArtifactStorage")
        self._bucket_name = bucket_name
        self._key_prefix = key_prefix.strip("/")
        self._client = s3_client

    @property
    def client(self) -> Any:
        if self._client is None:
            import boto3

            self._client = boto3.client("s3")
        return self._client

    def _qualify_key(self, key: str) -> str:
        clean_key = key.lstrip("/")
        if self._key_prefix and not clean_key.startswith(f"{self._key_prefix}/"):
            return f"{self._key_prefix}/{clean_key}"
        return clean_key

    def put_artifact(
        self,
        key: str,
        data: bytes,
        content_type: str = "application/pdf",
        expires_in: int = DEFAULT_PRESIGNED_EXPIRY_SECONDS,
    ) -> dict[str, Any]:
        qualified_key = self._qualify_key(key)
        sha256 = hashlib.sha256(data).hexdigest()
        self.client.put_object(
            Bucket=self._bucket_name,
            Key=qualified_key,
            Body=data,
            ContentType=content_type,
            ServerSideEncryption="AES256",
            Metadata={"sha256": sha256},
        )
        download_url = self.client.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": self._bucket_name,
                "Key": qualified_key,
            },
            ExpiresIn=int(expires_in),
        )
        return {
            "bucket": self._bucket_name,
            "key": qualified_key,
            "content_type": content_type,
            "size_bytes": len(data),
            "sha256": sha256,
            "expires_in_seconds": int(expires_in),
            "download_url": download_url,
        }
