"""Comprehensive 100% offline pytest suite for claw-tribunal-integrations."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import pymupdf as fitz
import httpx
import pytest

from core.adapter import (
    EndpointSpec,
    IrreversibleActionBlockedError,
    PortalSessionError,
    UnverifiedEndpointError,
)
from core.logger import REDACTED_VALUE, get_logger, mask_session_id, redact_sensitive
from core.secrets import AWSSecretsManagerProvider, SandboxSecretsProvider
from core.session_store import DynamoDBSessionStore, InMemorySessionStore
from core.storage import S3ArtifactStorage, SandboxArtifactStorage
from fixtures.generate_fixtures import generate_sample_order_pdf
from handler import handle_event, lambda_handler
from portals.nclt import (
    ARCHIVE_URL,
    MAX_INLINE_PAYLOAD_BYTES,
    NCLTAdapter,
    SEARCH_URL,
    WARMUP_URL,
    build_nclt_headers,
    encode_b64,
    encode_search_payload,
    parse_case_search_html,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.fixture(autouse=True)
def _force_sandbox_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarantee every test runs 100% offline in sandbox mode unless explicitly overridden."""
    monkeypatch.setenv("PORTAL_MODE", "sandbox")


@pytest.fixture(scope="session", autouse=True)
def _ensure_pdf_fixture() -> Path:
    return generate_sample_order_pdf(FIXTURES_DIR / "sample_order.pdf", num_pages=3)


def _api_event(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | str | None = None,
    query: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    is_base64: bool = False,
) -> dict[str, Any]:
    serialized_body: str | None
    if isinstance(body, dict):
        serialized_body = json.dumps(body)
    else:
        serialized_body = body
    if is_base64 and serialized_body is not None:
        serialized_body = base64.b64encode(serialized_body.encode("utf-8")).decode("ascii")
    return {
        "httpMethod": method,
        "path": path,
        "headers": headers or {"Content-Type": "application/json"},
        "queryStringParameters": query,
        "body": serialized_body,
        "isBase64Encoded": is_base64,
        "requestContext": {"requestId": "test-req-123"},
    }


def _make_pdf_bytes(target_min_bytes: int = 0, text: str = "NCLT Test Order") -> bytes:
    """Create a valid PDF, optionally padded with an embedded comment stream to exceed a byte size."""
    doc = fitz.open()
    try:
        page = doc.new_page(width=595, height=842)
        page.insert_text((72, 72), text, fontsize=12)
        raw = doc.tobytes()
    finally:
        doc.close()

    if target_min_bytes > len(raw):
        # Append valid PDF comments before/after EOF to reach the target byte size while
        # keeping the document parseable by PyMuPDF.
        padding_needed = target_min_bytes - len(raw)
        comment_block = b"\n%" + (b"A" * (padding_needed + 128)) + b"\n"
        raw = raw + comment_block
    return raw


# ---------------------------------------------------------------------------
# 1. NCLT Protocol Encoding & Headers
# ---------------------------------------------------------------------------


def test_nclt_base64_payload_encoding_and_plaintext_captcha() -> None:
    assert encode_b64("amravati") == "YW1yYXZhdGk="
    assert encode_b64("2018") == "MjAxOA=="

    payload = encode_search_payload(
        bench="amravati",
        case_type="cp_ib",
        case_no="123",
        case_year="2018",
        captcha_input="X7K9P2",
    )
    assert payload == {
        "bench": "YW1yYXZhdGk=",
        "case_type": "Y3BfaWI=",
        "case_no": "MTIz",
        "case_year": "MjAxOA==",
        "captcha_input": "X7K9P2",
    }


def test_nclt_required_headers() -> None:
    headers = build_nclt_headers(form_post=True)
    assert "Chrome/" in headers["User-Agent"]
    assert headers["Origin"] == "https://nclt.gov.in"
    assert headers["Referer"] == "https://nclt.gov.in/case-number-wise"
    assert "text/html,application/xhtml+xml" in headers["Accept"]
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"


# ---------------------------------------------------------------------------
# 2. HTML Parsing: Active 6-Column Table, Archive Edge Case, Missing Table
# ---------------------------------------------------------------------------


def test_parse_valid_six_column_nclt_table() -> None:
    html = (FIXTURES_DIR / "nclt_valid_result.html").read_text(encoding="utf-8")
    result = parse_case_search_html(html)

    assert result["portal"] == "nclt"
    assert result["status"] == "ok"
    assert len(result["records"]) == 2
    first = result["records"][0]
    assert first == {
        "s_no": "1",
        "filing_no": "2809101001232023",
        "case_no": "CP (IB)/123/9/AMR/2023",
        "petitioner_vs_respondent": "Apex Industrial Components Pvt. Ltd. Vs. Deccan Infra Projects Ltd.",
        "filing_date": "14-03-2023",
        "status": "Pending",
    }


def test_parse_pre_aug_2021_archive_colspan_edge_case() -> None:
    html = (FIXTURES_DIR / "nclt_archive_result.html").read_text(encoding="utf-8")
    result = parse_case_search_html(html)

    assert result == {
        "portal": "nclt",
        "status": "archived_pre_aug_2021",
        "archive_url": "https://nclt.gov.in/archive/",
        "records": [],
    }


def test_missing_results_table_raises_portal_session_error() -> None:
    broken_html = "<html><body><div class='alert'>CAPTCHA mismatch. Please retry.</div></body></html>"
    with pytest.raises(PortalSessionError) as exc_info:
        parse_case_search_html(broken_html)
    assert exc_info.value.http_status == 502
    assert exc_info.value.error_code == "portal_session_error"


def test_lambda_handler_search_valid_archive_and_missing_table() -> None:
    # Active post-2021 case search
    valid_resp = lambda_handler(
        _api_event(
            "POST",
            "/nclt/cases/search",
            body={
                "bench": "amravati",
                "case_type": "cp_ib",
                "case_no": "123",
                "case_year": "2023",
                "captcha_input": "ABCD12",
                "session_id": "sess-valid-001",
            },
        )
    )
    assert valid_resp["statusCode"] == 200
    valid_body = json.loads(valid_resp["body"])
    assert valid_body["status"] == "ok"
    assert len(valid_body["records"]) == 2

    # Pre-Aug-2021 archive case search
    archive_resp = lambda_handler(
        _api_event(
            "POST",
            "/nclt/cases/search",
            body={
                "bench": "amravati",
                "case_type": "cp_ib",
                "case_no": "42",
                "case_year": "2018",
                "captcha_input": "ABCD12",
                "session_id": "sess-archive-001",
            },
        )
    )
    assert archive_resp["statusCode"] == 200
    assert json.loads(archive_resp["body"]) == {
        "portal": "nclt",
        "status": "archived_pre_aug_2021",
        "archive_url": ARCHIVE_URL,
        "records": [],
    }

    # Missing table -> structured 502 PortalSessionError
    err_resp = lambda_handler(
        _api_event(
            "POST",
            "/nclt/cases/search",
            body={
                "bench": "amravati",
                "case_type": "cp_ib",
                "case_no": "99",
                "case_year": "2023",
                "captcha_input": "WRONG",
                "fixture": "missing_table",
            },
        )
    )
    assert err_resp["statusCode"] == 502
    assert json.loads(err_resp["body"])["error"] == "portal_session_error"


# ---------------------------------------------------------------------------
# 3. Live Protocol Flow Verification via Offline MockTransport
# ---------------------------------------------------------------------------


def test_live_mode_warmup_cookie_persistence_and_search_protocol() -> None:
    captured_requests: list[httpx.Request] = []
    valid_html = (FIXTURES_DIR / "nclt_valid_result.html").read_text(encoding="utf-8")

    def mock_transport_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        if str(request.url) == WARMUP_URL and request.method == "GET":
            return httpx.Response(
                200,
                text="<html><form id='nclt-case-search'></form></html>",
                headers={"Set-Cookie": "SSESS9f1a2b3c4d=livecookie123; Path=/; HttpOnly; Secure"},
            )
        if str(request.url) == SEARCH_URL and request.method == "POST":
            assert "SSESS9f1a2b3c4d=livecookie123" in request.headers.get("cookie", "")
            assert request.headers.get("origin") == "https://nclt.gov.in"
            assert request.headers.get("referer") == WARMUP_URL
            assert "application/x-www-form-urlencoded" in request.headers.get("content-type", "")
            form = parse_qs(request.content.decode("utf-8"))
            assert form["bench"] == ["YW1yYXZhdGk="]
            assert form["case_year"] == ["MjAyMw=="]
            assert form["captcha_input"] == ["LIVE99"]
            return httpx.Response(200, text=valid_html)
        raise AssertionError(f"Unexpected HTTP call: {request.method} {request.url}")

    session_store = InMemorySessionStore()
    client = httpx.Client(transport=httpx.MockTransport(mock_transport_handler))
    try:
        adapter = NCLTAdapter(
            mode="live",
            session_store=session_store,
            storage=SandboxArtifactStorage(),
            secrets=SandboxSecretsProvider(),
            http_client=client,
        )
        result = adapter.search_cases(
            bench="amravati",
            case_type="cp_ib",
            case_no="123",
            case_year="2023",
            captcha_input="LIVE99",
            session_id="live-session-001",
        )
    finally:
        client.close()

    assert result["status"] == "ok"
    assert len(result["records"]) == 2
    assert [r.method for r in captured_requests] == ["GET", "POST"]
    assert session_store.load_cookies("live-session-001") == {"SSESS9f1a2b3c4d": "livecookie123"}


# ---------------------------------------------------------------------------
# 4. Honesty Rules: 501 on pending_capture & 403 / dry_run on irreversible
# ---------------------------------------------------------------------------


def test_pending_capture_cause_list_returns_501() -> None:
    response = lambda_handler(_api_event("GET", "/nclt/cause-list", query={"bench": "amravati"}))
    assert response["statusCode"] == 501
    body = json.loads(response["body"])
    assert body["error"] == "pending_capture"
    assert body["portal"] == "nclt"
    assert body["endpoint"] == "get_cause_list"


def test_irreversible_efiling_hard_blocked_in_live_mode() -> None:
    live_adapter = NCLTAdapter(
        mode="live",
        session_store=InMemorySessionStore(),
        storage=SandboxArtifactStorage(),
        secrets=SandboxSecretsProvider(),
    )
    appeal_body = {
        "bench": "amravati",
        "case_type": "cp_ib",
        "case_no": "123",
        "case_year": "2023",
        "appellant": "Apex Industrial Components Pvt. Ltd.",
        "respondent": "Deccan Infra Projects Ltd.",
        "grounds": "Error in computation of operational debt.",
        "dry_run": True,  # Even dry_run=True MUST be hard-blocked in live mode
    }

    with pytest.raises(IrreversibleActionBlockedError):
        live_adapter.submit_efiling(payload=appeal_body, dry_run=True)

    resp = handle_event(
        _api_event("POST", "/nclt/efiling/appeal", body=appeal_body),
        adapter=live_adapter,
    )
    assert resp["statusCode"] == 403
    assert json.loads(resp["body"])["error"] == "irreversible_action_blocked"


def test_irreversible_efiling_sandbox_requires_dry_run_and_returns_validated_payload() -> None:
    appeal_payload = {
        "bench": "amravati",
        "case_type": "cp_ib",
        "case_no": "123",
        "case_year": "2023",
        "appellant": "Apex Industrial Components Pvt. Ltd.",
        "respondent": "Deccan Infra Projects Ltd.",
        "grounds": "Procedural irregularity in interim order.",
    }

    # Without dry_run=True -> 403 Forbidden even in sandbox
    blocked_resp = lambda_handler(
        _api_event("POST", "/nclt/efiling/appeal", body=appeal_payload)
    )
    assert blocked_resp["statusCode"] == 403
    assert json.loads(blocked_resp["body"])["error"] == "irreversible_action_blocked"

    # With dry_run=True in sandbox -> 200 validated payload inspection, no network execution
    dry_run_resp = lambda_handler(
        _api_event(
            "POST",
            "/nclt/efiling/appeal",
            body={**appeal_payload, "dry_run": True},
        )
    )
    assert dry_run_resp["statusCode"] == 200
    body = json.loads(dry_run_resp["body"])
    assert body["dry_run"] is True
    assert body["executed"] is False
    assert body["irreversible"] is True
    assert body["endpoint_status"] == "pending_capture"
    assert body["validated_payload"] == appeal_payload


def test_endpoint_spec_rejects_invalid_status() -> None:
    with pytest.raises(ValueError):
        EndpointSpec(name="bad", status="fabricated", irreversible=False)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 5. PyMuPDF Order Extraction & 6 MB Lambda Payload Guard (5.2 MB Threshold)
# ---------------------------------------------------------------------------


def test_extract_order_inline_base64_from_fixture() -> None:
    resp = lambda_handler(
        _api_event("GET", "/nclt/orders/extract", query={"order_id": "ord-2024-001"})
    )
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])

    assert body["portal"] == "nclt"
    assert body["delivery"] == "inline_base64"
    assert body["order_id"] == "ord-2024-001"
    assert body["page_count"] == 3
    assert "NATIONAL COMPANY LAW TRIBUNAL" in body["first_page_preview"]
    assert "CP (IB)/123/9/AMR/2023" in body["first_page_preview"]
    decoded = base64.b64decode(body["pdf_base64"])
    assert decoded.startswith(b"%PDF")
    assert len(decoded) == body["size_bytes"]


def test_extract_order_s3_presigned_fallback_exceeding_5_2mb_threshold() -> None:
    # A ~4.1 MB raw PDF expands ~33% in Base64 to ~5.46 MB (> 5.2 MB threshold, < 6 MB Lambda cap).
    oversized_pdf = _make_pdf_bytes(
        target_min_bytes=4_100_000,
        text="NATIONAL COMPANY LAW TRIBUNAL\nOVERSIZED ORDER FIXTURE FOR S3 FALLBACK",
    )
    storage = SandboxArtifactStorage(bucket_name="claw-tribunal-test-bucket")
    adapter = NCLTAdapter(
        mode="sandbox",
        session_store=InMemorySessionStore(),
        storage=storage,
        secrets=SandboxSecretsProvider(),
        inline_payload_threshold_bytes=MAX_INLINE_PAYLOAD_BYTES,
    )

    result = adapter.extract_order(order_id="large-order-999", pdf_bytes=oversized_pdf)

    assert result["delivery"] == "s3_presigned"
    assert "pdf_base64" not in result
    assert result["page_count"] == 1
    assert "OVERSIZED ORDER FIXTURE" in result["first_page_preview"]
    assert result["expires_in_seconds"] == 300
    assert result["download_url"].startswith("https://claw-tribunal-test-bucket.s3.sandbox.local/")
    assert result["s3_key"] in storage.objects
    assert storage.objects[result["s3_key"]] == oversized_pdf
    # Confirm final response JSON stays tiny (well under 6 MB Lambda cap)
    assert len(json.dumps(result).encode("utf-8")) < 4096


# ---------------------------------------------------------------------------
# 6. Stateless SessionStore, SecretsProvider, and ArtifactStorage
# ---------------------------------------------------------------------------


def test_in_memory_session_store_ttl_expiration() -> None:
    now = [1_700_000_000]
    store = InMemorySessionStore(clock=lambda: now[0])
    store.save_cookies("sess-1", {"SSESSabc": "tok1"}, ttl_seconds=60)
    assert store.load_cookies("sess-1") == {"SSESSabc": "tok1"}

    now[0] += 61
    assert store.load_cookies("sess-1") == {}


def test_dynamodb_session_store_serializes_cookies_and_ttl() -> None:
    stored_items: dict[str, dict[str, Any]] = {}

    class FakeDynamoDBClient:
        def put_item(self, *, TableName: str, Item: dict[str, Any]) -> None:
            assert TableName == "nclt-sessions-table"
            stored_items[Item["session_id"]["S"]] = Item

        def get_item(self, *, TableName: str, Key: dict[str, Any], ConsistentRead: bool) -> dict[str, Any]:
            assert ConsistentRead is True
            item = stored_items.get(Key["session_id"]["S"])
            return {"Item": item} if item else {}

        def delete_item(self, *, TableName: str, Key: dict[str, Any]) -> None:
            stored_items.pop(Key["session_id"]["S"], None)

    now = [1_750_000_000]
    store = DynamoDBSessionStore(
        table_name="nclt-sessions-table",
        dynamodb_client=FakeDynamoDBClient(),
        clock=lambda: now[0],
    )
    store.save_cookies("ddb-sess-1", {"SSESSxyz": "cookie-val"}, ttl_seconds=1800)

    raw_item = stored_items["ddb-sess-1"]
    assert raw_item["ttl"] == {"N": str(1_750_001_800)}
    assert json.loads(raw_item["cookies_json"]["S"]) == {"SSESSxyz": "cookie-val"}
    assert store.load_cookies("ddb-sess-1") == {"SSESSxyz": "cookie-val"}

    now[0] = 1_750_001_800
    assert store.load_cookies("ddb-sess-1") == {}


def test_s3_artifact_storage_put_and_presign() -> None:
    calls: dict[str, Any] = {}

    class FakeS3Client:
        def put_object(self, **kwargs: Any) -> None:
            calls["put_object"] = kwargs

        def generate_presigned_url(self, ClientMethod: str, *, Params: dict[str, Any], ExpiresIn: int) -> str:
            calls["presign"] = {"method": ClientMethod, "params": Params, "expires_in": ExpiresIn}
            return f"https://s3.ap-south-1.amazonaws.com/{Params['Bucket']}/{Params['Key']}?expires={ExpiresIn}"

    storage = S3ArtifactStorage(bucket_name="prod-bucket", s3_client=FakeS3Client())
    meta = storage.put_artifact("orders/test.pdf", b"%PDF-1.7-demo", expires_in=300)

    assert calls["put_object"]["Bucket"] == "prod-bucket"
    assert calls["put_object"]["Key"] == "orders/test.pdf"
    assert calls["put_object"]["ServerSideEncryption"] == "AES256"
    assert calls["presign"]["expires_in"] == 300
    assert meta["expires_in_seconds"] == 300
    assert "prod-bucket/orders/test.pdf" in meta["download_url"]


def test_secrets_provider_sandbox_and_aws_mock() -> None:
    sandbox = SandboxSecretsProvider(values={"captcha_mode": "manual"})
    assert sandbox.get_value("captcha_mode") == "manual"

    class FakeSecretsClient:
        def get_secret_value(self, *, SecretId: str) -> dict[str, str]:
            assert SecretId == "arn:aws:secretsmanager:ap-south-1:123456789012:secret:nclt"
            return {"SecretString": json.dumps({"proxy_token": "tok-xyz"})}

    aws_provider = AWSSecretsManagerProvider(
        default_secret_arn="arn:aws:secretsmanager:ap-south-1:123456789012:secret:nclt",
        secrets_client=FakeSecretsClient(),
    )
    assert aws_provider.get_value("proxy_token") == "tok-xyz"


# ---------------------------------------------------------------------------
# 7. Recursive Structured Log Redaction
# ---------------------------------------------------------------------------


def test_recursive_log_redaction_and_session_id_masking() -> None:
    payload = {
        "session_id": "nclt-9f8e7d6c5b4a",
        "headers": {
            "Cookie": "SSESS12345=topsecretvalue",
            "Set-Cookie": "SSESS12345=newsecret; HttpOnly",
            "X-CSRF-Token": "csrf-secret-999",
            "Authorization": "Bearer super-secret-jwt",
            "User-Agent": "Chrome/128.0.0.0",
        },
        "nested": [
            {
                "password": "my-password",
                "captcha_input": "7G8H9J",
                "deep": {
                    "session_id": "sess-1234567890",
                    "raw_note": "Observed header SSESSabc999=leakedtoken in trace",
                },
            }
        ],
    }

    sanitized = redact_sensitive(payload)
    assert sanitized["session_id"] == mask_session_id("nclt-9f8e7d6c5b4a")
    assert "9f8e7d6c" not in sanitized["session_id"]
    assert sanitized["headers"]["Cookie"] == REDACTED_VALUE
    assert sanitized["headers"]["Set-Cookie"] == REDACTED_VALUE
    assert sanitized["headers"]["X-CSRF-Token"] == REDACTED_VALUE
    assert sanitized["headers"]["Authorization"] == REDACTED_VALUE
    assert sanitized["headers"]["User-Agent"] == "Chrome/128.0.0.0"
    assert sanitized["nested"][0]["password"] == REDACTED_VALUE
    assert sanitized["nested"][0]["captcha_input"] == REDACTED_VALUE
    assert sanitized["nested"][0]["deep"]["session_id"] == mask_session_id("sess-1234567890")
    assert "leakedtoken" not in sanitized["nested"][0]["deep"]["raw_note"]

    # Verify JSON log stream output itself contains zero leaked secrets
    buffer = io.StringIO()
    logger = get_logger("test.redaction.logger", stream=buffer)
    logger.info(
        "Request trace",
        cookie="SSESS111=verysecret",
        authorization="AWS4-HMAC-SHA256 SecretSig",
        captcha_input="SECRET_CAP",
        session_id="session-abcdef123456",
    )
    raw_line = buffer.getvalue().strip()
    parsed_log = json.loads(raw_line)
    assert parsed_log["context"]["cookie"] == REDACTED_VALUE
    assert parsed_log["context"]["authorization"] == REDACTED_VALUE
    assert parsed_log["context"]["captcha_input"] == REDACTED_VALUE
    assert "verysecret" not in raw_line
    assert "SecretSig" not in raw_line
    assert "SECRET_CAP" not in raw_line
    assert "session-abcdef123456" not in raw_line


# ---------------------------------------------------------------------------
# 8. API Gateway Routing Edge Cases
# ---------------------------------------------------------------------------


def test_health_and_routing_error_responses() -> None:
    health = lambda_handler(_api_event("GET", "/health"))
    assert health["statusCode"] == 200
    health_body = json.loads(health["body"])
    assert health_body["mode"] == "sandbox"
    assert len(health_body["endpoints"]) == 4

    not_found = lambda_handler(_api_event("GET", "/unknown/path"))
    assert not_found["statusCode"] == 404

    wrong_method = lambda_handler(_api_event("GET", "/nclt/cases/search"))
    assert wrong_method["statusCode"] == 405

    bad_json = lambda_handler(_api_event("POST", "/nclt/cases/search", body="{invalid-json"))
    assert bad_json["statusCode"] == 400
