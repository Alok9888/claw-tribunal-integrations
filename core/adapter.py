"""Abstract portal adapter contract and strict endpoint honesty enforcement."""

from __future__ import annotations

from abc import ABC
from dataclasses import dataclass
from typing import Any, ClassVar, Literal

from core.logger import StructuredLogger, get_logger
from core.secrets import SecretsProvider
from core.session_store import SessionStore
from core.storage import ArtifactStorage

EndpointStatus = Literal["verified", "pending_capture"]
PortalMode = Literal["sandbox", "live"]


class PortalError(Exception):
    """Base structured exception mapped cleanly to API Gateway HTTP responses."""

    http_status: int = 500
    error_code: str = "portal_error"

    def __init__(
        self,
        message: str,
        *,
        portal: str = "unknown",
        endpoint: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.portal = portal
        self.endpoint = endpoint
        self.details = details or {}

    def to_response_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "error": self.error_code,
            "message": self.message,
            "portal": self.portal,
        }
        if self.endpoint:
            body["endpoint"] = self.endpoint
        if self.details:
            body["details"] = self.details
        return body


class UnverifiedEndpointError(PortalError):
    """Raised when an endpoint has status 'pending_capture' (HTTP 501)."""

    http_status: int = 501
    error_code: str = "pending_capture"


class IrreversibleActionBlockedError(PortalError):
    """Raised when an irreversible endpoint is blocked by safety rules (HTTP 403)."""

    http_status: int = 403
    error_code: str = "irreversible_action_blocked"


class PortalSessionError(PortalError):
    """Raised when upstream portal session/CAPTCHA state is invalid or results are absent."""

    http_status: int = 502
    error_code: str = "portal_session_error"


class ValidationError(PortalError):
    """Raised when client request parameters fail schema validation (HTTP 400)."""

    http_status: int = 400
    error_code: str = "validation_error"


@dataclass(frozen=True)
class EndpointSpec:
    """Declarative verification and safety specification for a portal endpoint."""

    name: str
    status: EndpointStatus
    irreversible: bool = False
    http_method: str = ""
    route: str = ""
    description: str = ""

    def __post_init__(self) -> None:
        if self.status not in ("verified", "pending_capture"):
            raise ValueError(
                f"Invalid EndpointSpec status {self.status!r}; expected 'verified' or 'pending_capture'."
            )


class PortalAdapter(ABC):
    """Base class for government tribunal adapters with built-in honesty guardrails."""

    PORTAL_NAME: ClassVar[str] = ""
    ENDPOINTS: ClassVar[dict[str, EndpointSpec]] = {}

    def __init__(
        self,
        *,
        mode: PortalMode,
        session_store: SessionStore,
        storage: ArtifactStorage,
        secrets: SecretsProvider,
        logger: StructuredLogger | None = None,
    ) -> None:
        if mode not in ("sandbox", "live"):
            raise ValueError(f"Unsupported PORTAL_MODE {mode!r}; expected 'sandbox' or 'live'.")
        self.mode: PortalMode = mode
        self.session_store = session_store
        self.storage = storage
        self.secrets = secrets
        self.logger = logger or get_logger(f"portal.{self.PORTAL_NAME or 'base'}")

    def get_endpoint_spec(self, endpoint_name: str) -> EndpointSpec:
        spec = self.ENDPOINTS.get(endpoint_name)
        if spec is None:
            raise ValidationError(
                f"Unknown endpoint '{endpoint_name}' for portal '{self.PORTAL_NAME}'.",
                portal=self.PORTAL_NAME,
                endpoint=endpoint_name,
            )
        return spec

    def enforce_endpoint_policy(
        self,
        endpoint_name: str,
        *,
        dry_run: bool = False,
    ) -> EndpointSpec:
        """Enforce honesty and irreversibility guardrails before any endpoint executes.

        Rules:
        1. Irreversible endpoints are hard-blocked (403) in live mode regardless of dry_run.
           In sandbox mode, they only permit dry_run=True request payload inspection.
        2. Non-irreversible pending_capture endpoints always raise UnverifiedEndpointError (501).
        """
        spec = self.get_endpoint_spec(endpoint_name)

        if spec.irreversible:
            if self.mode == "live":
                raise IrreversibleActionBlockedError(
                    f"Endpoint '{spec.name}' is marked irreversible and is hard-blocked in live mode.",
                    portal=self.PORTAL_NAME,
                    endpoint=spec.name,
                    details={"mode": self.mode, "irreversible": True, "status": spec.status},
                )
            if not dry_run:
                raise IrreversibleActionBlockedError(
                    f"Endpoint '{spec.name}' is marked irreversible; only dry_run=true payload inspection is allowed in sandbox mode.",
                    portal=self.PORTAL_NAME,
                    endpoint=spec.name,
                    details={"mode": self.mode, "irreversible": True, "dry_run_required": True},
                )
            return spec

        if spec.status == "pending_capture":
            raise UnverifiedEndpointError(
                f"Endpoint '{spec.name}' has not been captured and verified against live traffic (status: pending_capture).",
                portal=self.PORTAL_NAME,
                endpoint=spec.name,
                details={"status": spec.status, "mode": self.mode},
            )

        return spec

    def endpoint_matrix(self) -> list[dict[str, Any]]:
        """Return machine-readable status metadata for every registered endpoint."""
        return [
            {
                "name": spec.name,
                "status": spec.status,
                "irreversible": spec.irreversible,
                "http_method": spec.http_method,
                "route": spec.route,
                "description": spec.description,
            }
            for spec in self.ENDPOINTS.values()
        ]
