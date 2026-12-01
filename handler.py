"""AWS Lambda + API Gateway proxy handler for claw-tribunal-integrations.

Completely stateless: never stores session cookies in module-level globals.
Driven by `PORTAL_MODE` (`sandbox` | `live`).
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any, cast

from core.adapter import PortalError, PortalMode, ValidationError
from core.logger import StructuredLogger, get_logger
from core.secrets import AWSSecretsManagerProvider, SandboxSecretsProvider, SecretsProvider
from core.session_store import DynamoDBSessionStore, InMemorySessionStore, SessionStore
from core.storage import ArtifactStorage, S3ArtifactStorage, SandboxArtifactStorage
from portals.nclt import NCLTAdapter

DEFAULT_RESPONSE_HEADERS: dict[str, str] = {
    "Content-Type": "application/json",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


def _resolve_portal_mode() -> PortalMode:
    raw = os.environ.get("PORTAL_MODE", "sandbox").strip().lower()
    if raw not in ("sandbox", "live"):
        raise ValidationError(
            f"Invalid PORTAL_MODE '{raw}'; expected 'sandbox' or 'live'.",
            portal="nclt",
        )
    return cast(PortalMode, raw)


def build_nclt_adapter(
    *,
    mode: PortalMode | None = None,
    session_store: SessionStore | None = None,
    storage: ArtifactStorage | None = None,
    secrets: SecretsProvider | None = None,
    logger: StructuredLogger | None = None,
) -> NCLTAdapter:
    """Construct a stateless NCLTAdapter wired to AWS or sandbox backends."""
    resolved_mode = mode or _resolve_portal_mode()
    resolved_logger = logger or get_logger("claw-tribunal-integrations")

    if resolved_mode == "live":
        resolved_session_store = session_store or DynamoDBSessionStore(
            table_name=os.environ.get("SESSION_TABLE_NAME", ""),
        )
        resolved_storage = storage or S3ArtifactStorage(
            bucket_name=os.environ.get("ARTIFACTS_BUCKET", ""),
        )
        resolved_secrets = secrets or AWSSecretsManagerProvider(
            default_secret_arn=os.environ.get("SECRET_ARN", ""),
        )
    else:
        resolved_session_store = session_store or InMemorySessionStore()
        resolved_storage = storage or SandboxArtifactStorage()
        resolved_secrets = secrets or SandboxSecretsProvider()

    return NCLTAdapter(
        mode=resolved_mode,
        session_store=resolved_session_store,
        storage=resolved_storage,
        secrets=resolved_secrets,
        logger=resolved_logger,
    )


def _json_response(status_code: int, body: dict[str, Any]) -> dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": dict(DEFAULT_RESPONSE_HEADERS),
        "body": json.dumps(body, ensure_ascii=False),
    }


def _parse_json_body(event: dict[str, Any]) -> dict[str, Any]:
    raw_body = event.get("body")
    if raw_body is None or raw_body == "":
        return {}
    if isinstance(raw_body, dict):
        return raw_body
    if event.get("isBase64Encoded"):
        raw_body = base64.b64decode(raw_body).decode("utf-8")
    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise ValidationError(
            f"Request body is not valid JSON: {exc.msg}",
            portal="nclt",
        ) from exc
    if not isinstance(parsed, dict):
        raise ValidationError("Request body must be a JSON object.", portal="nclt")
    return parsed


def _normalize_path(path: str) -> str:
    stripped = (path or "/").strip()
    if not stripped.startswith("/"):
        stripped = f"/{stripped}"
    return stripped.rstrip("/") or "/"


def handle_event(
    event: dict[str, Any],
    context: Any = None,
    *,
    adapter: NCLTAdapter | None = None,
    session_store: SessionStore | None = None,
    storage: ArtifactStorage | None = None,
    secrets: SecretsProvider | None = None,
    logger: StructuredLogger | None = None,
) -> dict[str, Any]:
    """Dispatch an AWS API Gateway REST proxy event to the appropriate NCLT route."""
    active_logger = logger or get_logger("claw-tribunal-integrations")
    method = str(event.get("httpMethod", "")).upper()
    path = _normalize_path(str(event.get("path", "/")))
    query_params = event.get("queryStringParameters") or {}
    request_id = getattr(context, "aws_request_id", None) or (
        event.get("requestContext", {}).get("requestId")
    )

    active_logger.info(
        "Incoming API Gateway request",
        method=method,
        path=path,
        request_id=request_id,
        headers=event.get("headers") or {},
    )

    try:
        active_adapter = adapter or build_nclt_adapter(
            session_store=session_store,
            storage=storage,
            secrets=secrets,
            logger=active_logger,
        )

        if path == "/health" and method == "GET":
            return _json_response(
                200,
                {
                    "status": "ok",
                    "service": "claw-tribunal-integrations",
                    "portal": active_adapter.PORTAL_NAME,
                    "mode": active_adapter.mode,
                    "endpoints": active_adapter.endpoint_matrix(),
                },
            )

        if path == "/nclt/cases/search":
            if method != "POST":
                return _json_response(
                    405,
                    {"error": "method_not_allowed", "message": "Use POST for /nclt/cases/search."},
                )
            body = _parse_json_body(event)
            result = active_adapter.search_cases(
                bench=body.get("bench", ""),
                case_type=body.get("case_type", ""),
                case_no=body.get("case_no", ""),
                case_year=body.get("case_year", ""),
                captcha_input=body.get("captcha_input", ""),
                session_id=body.get("session_id"),
                fixture=body.get("fixture"),
            )
            return _json_response(200, result)

        if path == "/nclt/orders/extract":
            if method != "GET":
                return _json_response(
                    405,
                    {"error": "method_not_allowed", "message": "Use GET for /nclt/orders/extract."},
                )
            result = active_adapter.extract_order(
                order_url=query_params.get("order_url"),
                order_id=query_params.get("order_id"),
                session_id=query_params.get("session_id"),
            )
            return _json_response(200, result)

        if path == "/nclt/cause-list":
            if method != "GET":
                return _json_response(
                    405,
                    {"error": "method_not_allowed", "message": "Use GET for /nclt/cause-list."},
                )
            result = active_adapter.get_cause_list(
                bench=query_params.get("bench"),
                date=query_params.get("date"),
            )
            return _json_response(200, result)

        if path == "/nclt/efiling/appeal":
            if method != "POST":
                return _json_response(
                    405,
                    {"error": "method_not_allowed", "message": "Use POST for /nclt/efiling/appeal."},
                )
            body = _parse_json_body(event)
            dry_run = bool(body.get("dry_run", False))
            result = active_adapter.submit_efiling(payload=body, dry_run=dry_run)
            return _json_response(200, result)

        return _json_response(
            404,
            {
                "error": "not_found",
                "message": f"No route matched {method} {path}.",
            },
        )

    except PortalError as exc:
        active_logger.warning(
            "Portal request rejected or failed",
            error_code=exc.error_code,
            http_status=exc.http_status,
            portal=exc.portal,
            endpoint=exc.endpoint,
            details=exc.details,
        )
        return _json_response(exc.http_status, exc.to_response_body())

    except Exception as exc:
        active_logger.error(
            "Unhandled error in Lambda handler",
            error_type=type(exc).__name__,
            path=path,
            method=method,
        )
        return _json_response(
            500,
            {
                "error": "internal_server_error",
                "message": "An unexpected internal error occurred.",
            },
        )


def lambda_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    """AWS Lambda entrypoint."""
    return handle_event(event, context)
