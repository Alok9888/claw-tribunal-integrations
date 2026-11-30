"""National Company Law Tribunal (NCLT) public portal adapter.

Implements the reverse-engineered Drupal HTTP protocol for https://nclt.gov.in:
- Session Warmup: GET https://nclt.gov.in/case-number-wise (initializes SSESS... cookie)
- Case Search:    POST https://nclt.gov.in/case-number-wise-search (form-urlencoded)
  with Base64-encoded bench, case_type, case_no, case_year and plaintext captcha_input.
- HTML Parsing:   BeautifulSoup4 extraction from `div.nclt-results-table table.table-bordered`
  including the pre-31-August-2021 archive notice and missing-table session failure detection.
- Order PDF:      PyMuPDF (fitz) page/text extraction with 5.2 MB Lambda payload guard
  falling back to S3 presigned URLs (ExpiresIn=300).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

import fitz
import httpx
from bs4 import BeautifulSoup

from core.adapter import (
    EndpointSpec,
    PortalAdapter,
    PortalMode,
    PortalSessionError,
    ValidationError,
)
from core.logger import StructuredLogger
from core.secrets import SecretsProvider
from core.session_store import SessionStore
from core.storage import ArtifactStorage, DEFAULT_PRESIGNED_EXPIRY_SECONDS

BASE_URL = "https://nclt.gov.in"
WARMUP_URL = f"{BASE_URL}/case-number-wise"
SEARCH_URL = f"{BASE_URL}/case-number-wise-search"
ARCHIVE_URL = f"{BASE_URL}/archive/"

CHROME_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/128.0.0.0 Safari/537.36"
)

# AWS Lambda synchronous response limit is 6 MB (6,291,456 bytes).
# Enforce a 5.2 MB serialized JSON ceiling so ~33% Base64 expansion and API Gateway
# response framing never exceed the hard limit.
MAX_INLINE_PAYLOAD_BYTES = 5_200_000
DEFAULT_FIRST_PAGE_PREVIEW_CHARS = 1000
DEFAULT_SESSION_TTL_SECONDS = 1800

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"

_ARCHIVE_NOTICE_PATTERN = re.compile(r"prior\s+to\s+31\s+august\s*,\s*2021", re.IGNORECASE)
_SAFE_KEY_CHARS = re.compile(r"[^a-zA-Z0-9._-]+")


def encode_b64(value: str | int) -> str:
    """Base64-encode a single NCLT search field string."""
    return base64.b64encode(str(value).strip().encode("utf-8")).decode("ascii")


def encode_search_payload(
    *,
    bench: str,
    case_type: str,
    case_no: str | int,
    case_year: str | int,
    captcha_input: str,
) -> dict[str, str]:
    """Build the exact NCLT POST form payload.

    `bench`, `case_type`, `case_no`, and `case_year` are Base64-encoded;
    `captcha_input` is passed in plaintext bound to the active `SSESS...` cookie.
    """
    return {
        "bench": encode_b64(bench),
        "case_type": encode_b64(case_type),
        "case_no": encode_b64(case_no),
        "case_year": encode_b64(case_year),
        "captcha_input": str(captcha_input).strip(),
    }


def build_nclt_headers(*, form_post: bool = False) -> dict[str, str]:
    """Return the verified HTTP headers required by https://nclt.gov.in."""
    headers = {
        "User-Agent": CHROME_USER_AGENT,
        "Origin": BASE_URL,
        "Referer": WARMUP_URL,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    if form_post:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    return headers


def _clean_cell_text(text: str) -> str:
    return " ".join(text.split())


def parse_case_search_html(html: str) -> dict[str, Any]:
    """Parse the HTML response from POST https://nclt.gov.in/case-number-wise-search.

    Handles:
    1. Standard 6-column table (`S. No`, `Filing No.`, `Case No`,
       `Petitioner Vs. Respondent`, `Filing Date`, `Status`).
    2. Pre-31-August-2021 archive notice in a single `<td colspan="6">`.
    3. Missing results table -> raises `PortalSessionError`.
    """
    soup = BeautifulSoup(html, "html.parser")
    table = soup.select_one("div.nclt-results-table table.table-bordered")
    if table is None:
        raise PortalSessionError(
            "NCLT results table ('div.nclt-results-table table.table-bordered') missing in 200 OK response; "
            "Drupal SSESS session cookie may be expired or CAPTCHA validation failed.",
            portal="nclt",
            endpoint="search_cases",
            details={"reason": "missing_results_table"},
        )

    tbody = table.find("tbody")
    rows = tbody.find_all("tr") if tbody is not None else table.find_all("tr")

    records: list[dict[str, str]] = []
    for row in rows:
        cells = row.find_all("td")
        if not cells:
            # Skip header rows that only contain <th> elements.
            continue

        if len(cells) == 1:
            colspan = str(cells[0].get("colspan", "")).strip()
            cell_text = _clean_cell_text(cells[0].get_text(" ", strip=True))
            if colspan == "6" and _ARCHIVE_NOTICE_PATTERN.search(cell_text):
                return {
                    "portal": "nclt",
                    "status": "archived_pre_aug_2021",
                    "archive_url": ARCHIVE_URL,
                    "records": [],
                }
            # Non-archive single-cell message (e.g., "No records found")
            continue

        if len(cells) < 6:
            continue

        values = [_clean_cell_text(cell.get_text(" ", strip=True)) for cell in cells[:6]]
        records.append(
            {
                "s_no": values[0],
                "filing_no": values[1],
                "case_no": values[2],
                "petitioner_vs_respondent": values[3],
                "filing_date": values[4],
                "status": values[5],
            }
        )

    return {
        "portal": "nclt",
        "status": "ok",
        "records": records,
    }


def _has_drupal_session_cookie(cookies: dict[str, str]) -> bool:
    return any(name.startswith("SSESS") and bool(val) for name, val in cookies.items())


def _format_cookie_header(cookies: dict[str, str]) -> str:
    return "; ".join(f"{name}={value}" for name, value in cookies.items())


def _extract_response_cookies(response: httpx.Response) -> dict[str, str]:
    extracted: dict[str, str] = {}
    for name, value in response.cookies.items():
        extracted[str(name)] = str(value)
    return extracted


class NCLTAdapter(PortalAdapter):
    """Production adapter wrapping India's National Company Law Tribunal portal."""

    PORTAL_NAME: ClassVar[str] = "nclt"
    ENDPOINTS: ClassVar[dict[str, EndpointSpec]] = {
        "search_cases": EndpointSpec(
            name="search_cases",
            status="verified",
            irreversible=False,
            http_method="POST",
            route="/nclt/cases/search",
            description="Search NCLT cases by bench, case type, number, year, and session-bound CAPTCHA.",
        ),
        "extract_order": EndpointSpec(
            name="extract_order",
            status="verified",
            irreversible=False,
            http_method="GET",
            route="/nclt/orders/extract",
            description="Download and extract NCLT order PDF metadata/text with 5.2 MB S3 presigned fallback.",
        ),
        "get_cause_list": EndpointSpec(
            name="get_cause_list",
            status="pending_capture",
            irreversible=False,
            http_method="GET",
            route="/nclt/cause-list",
            description="Daily NCLT cause list endpoint (pending live HAR protocol capture).",
        ),
        "submit_efiling": EndpointSpec(
            name="submit_efiling",
            status="pending_capture",
            irreversible=True,
            http_method="POST",
            route="/nclt/efiling/appeal",
            description="Irreversible e-filing appeal submission (hard-blocked in live; dry_run only in sandbox).",
        ),
    }

    def __init__(
        self,
        *,
        mode: PortalMode,
        session_store: SessionStore,
        storage: ArtifactStorage,
        secrets: SecretsProvider,
        logger: StructuredLogger | None = None,
        http_client: httpx.Client | None = None,
        fixtures_dir: Path | None = None,
        inline_payload_threshold_bytes: int = MAX_INLINE_PAYLOAD_BYTES,
        session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    ) -> None:
        super().__init__(
            mode=mode,
            session_store=session_store,
            storage=storage,
            secrets=secrets,
            logger=logger,
        )
        self._http_client = http_client
        self._fixtures_dir = fixtures_dir or FIXTURES_DIR
        self.inline_payload_threshold_bytes = int(inline_payload_threshold_bytes)
        self.session_ttl_seconds = int(session_ttl_seconds)

    def _validate_non_empty(self, fields: dict[str, Any], endpoint: str) -> None:
        missing = [k for k, v in fields.items() if v is None or not str(v).strip()]
        if missing:
            raise ValidationError(
                f"Missing required parameter(s): {', '.join(missing)}",
                portal=self.PORTAL_NAME,
                endpoint=endpoint,
                details={"missing_fields": missing},
            )

    def warmup_session(
        self,
        session_id: str,
        *,
        client: httpx.Client | None = None,
    ) -> dict[str, str]:
        """Initialize a Drupal PHP session (`SSESS...`) via GET /case-number-wise."""
        existing = self.session_store.load_cookies(session_id)
        if _has_drupal_session_cookie(existing):
            return existing

        if self.mode == "sandbox":
            cookies = dict(existing)
            cookies["SSESSsandbox9a1b2c3d4e"] = f"sandbox-session-{session_id[:8]}"
            self.session_store.save_cookies(
                session_id,
                cookies,
                ttl_seconds=self.session_ttl_seconds,
            )
            self.logger.info(
                "Sandbox NCLT session initialized",
                session_id=session_id,
                mode=self.mode,
            )
            return cookies

        active_client = client or self._http_client
        owns_client = active_client is None
        if active_client is None:
            active_client = httpx.Client(timeout=15.0, follow_redirects=True)

        try:
            response = active_client.get(
                WARMUP_URL,
                headers=build_nclt_headers(form_post=False),
            )
            if response.status_code != 200:
                raise PortalSessionError(
                    f"NCLT session warmup failed with HTTP {response.status_code}.",
                    portal=self.PORTAL_NAME,
                    endpoint="search_cases",
                    details={"status_code": response.status_code},
                )
            cookies = {**existing, **_extract_response_cookies(response)}
            if not _has_drupal_session_cookie(cookies):
                raise PortalSessionError(
                    "NCLT session warmup did not return a Drupal SSESS session cookie.",
                    portal=self.PORTAL_NAME,
                    endpoint="search_cases",
                    details={"reason": "missing_ssess_cookie"},
                )
            self.session_store.save_cookies(
                session_id,
                cookies,
                ttl_seconds=self.session_ttl_seconds,
            )
            self.logger.info(
                "Live NCLT session warmed up",
                session_id=session_id,
                cookie_count=len(cookies),
            )
            return cookies
        finally:
            if owns_client:
                active_client.close()

    def search_cases(
        self,
        *,
        bench: str,
        case_type: str,
        case_no: str | int,
        case_year: str | int,
        captcha_input: str,
        session_id: str | None = None,
        fixture: str | None = None,
    ) -> dict[str, Any]:
        """Search NCLT cases via verified POST /case-number-wise-search protocol."""
        self.enforce_endpoint_policy("search_cases")
        self._validate_non_empty(
            {
                "bench": bench,
                "case_type": case_type,
                "case_no": case_no,
                "case_year": case_year,
                "captcha_input": captcha_input,
            },
            endpoint="search_cases",
        )

        active_session_id = (session_id or f"nclt-{uuid.uuid4().hex}").strip()
        encoded_payload = encode_search_payload(
            bench=bench,
            case_type=case_type,
            case_no=case_no,
            case_year=case_year,
            captcha_input=captcha_input,
        )

        self.logger.info(
            "Executing NCLT case search",
            mode=self.mode,
            session_id=active_session_id,
            bench=bench,
            case_type=case_type,
            case_year=str(case_year),
            captcha_input=captcha_input,
        )

        if self.mode == "sandbox":
            cookies = self.warmup_session(active_session_id)
            html = self._load_sandbox_search_html(case_year=str(case_year), fixture=fixture)
            # Refresh TTL in session store to match live lifecycle.
            self.session_store.save_cookies(
                active_session_id,
                cookies,
                ttl_seconds=self.session_ttl_seconds,
            )
            return parse_case_search_html(html)

        active_client = self._http_client
        owns_client = active_client is None
        if active_client is None:
            active_client = httpx.Client(timeout=20.0, follow_redirects=True)

        try:
            cookies = self.warmup_session(active_session_id, client=active_client)
            search_headers = build_nclt_headers(form_post=True)
            if cookies:
                search_headers["Cookie"] = _format_cookie_header(cookies)
            response = active_client.post(
                SEARCH_URL,
                data=encoded_payload,
                headers=search_headers,
            )
            if response.status_code != 200:
                raise PortalSessionError(
                    f"NCLT search endpoint returned unexpected HTTP {response.status_code}.",
                    portal=self.PORTAL_NAME,
                    endpoint="search_cases",
                    details={"status_code": response.status_code},
                )

            updated_cookies = {**cookies, **_extract_response_cookies(response)}
            self.session_store.save_cookies(
                active_session_id,
                updated_cookies,
                ttl_seconds=self.session_ttl_seconds,
            )
            return parse_case_search_html(response.text)
        finally:
            if owns_client:
                active_client.close()

    def _load_sandbox_search_html(self, *, case_year: str, fixture: str | None) -> str:
        if fixture == "missing_table":
            return (
                "<!doctype html><html><body>"
                "<div class='messages messages--error'>Invalid CAPTCHA or expired session.</div>"
                "</body></html>"
            )

        use_archive = False
        if fixture == "archive":
            use_archive = True
        elif fixture == "valid":
            use_archive = False
        else:
            try:
                use_archive = int(case_year.strip()) < 2021
            except ValueError:
                use_archive = False

        filename = "nclt_archive_result.html" if use_archive else "nclt_valid_result.html"
        fixture_path = self._fixtures_dir / filename
        return fixture_path.read_text(encoding="utf-8")

    def extract_order(
        self,
        *,
        order_url: str | None = None,
        order_id: str | None = None,
        session_id: str | None = None,
        pdf_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        """Download or load an NCLT order PDF, extract text with PyMuPDF, and apply 6 MB payload guard."""
        self.enforce_endpoint_policy("extract_order")

        resolved_order_id = (order_id or self._derive_order_id(order_url) or "sample-order").strip()
        raw_pdf = pdf_bytes if pdf_bytes is not None else self._fetch_order_pdf_bytes(
            order_url=order_url,
            session_id=session_id,
        )

        if not raw_pdf:
            raise ValidationError(
                "Order PDF payload is empty.",
                portal=self.PORTAL_NAME,
                endpoint="extract_order",
            )

        try:
            with fitz.open(stream=raw_pdf, filetype="pdf") as doc:
                page_count = int(doc.page_count)
                first_page_preview = (
                    doc[0].get_text("text").strip()[:DEFAULT_FIRST_PAGE_PREVIEW_CHARS]
                    if page_count > 0
                    else ""
                )
        except Exception as exc:
            raise ValidationError(
                f"Failed to parse NCLT order PDF: {exc}",
                portal=self.PORTAL_NAME,
                endpoint="extract_order",
            ) from exc

        sha256 = hashlib.sha256(raw_pdf).hexdigest()
        b64_pdf = base64.b64encode(raw_pdf).decode("ascii")

        inline_candidate: dict[str, Any] = {
            "portal": self.PORTAL_NAME,
            "status": "ok",
            "delivery": "inline_base64",
            "order_id": resolved_order_id,
            "page_count": page_count,
            "first_page_preview": first_page_preview,
            "size_bytes": len(raw_pdf),
            "sha256": sha256,
            "pdf_base64": b64_pdf,
        }

        serialized_size = len(json.dumps(inline_candidate, ensure_ascii=False).encode("utf-8"))
        if serialized_size <= self.inline_payload_threshold_bytes:
            self.logger.info(
                "Returning NCLT order PDF inline",
                order_id=resolved_order_id,
                size_bytes=len(raw_pdf),
                serialized_json_bytes=serialized_size,
                delivery="inline_base64",
            )
            return inline_candidate

        safe_order_slug = _SAFE_KEY_CHARS.sub("-", resolved_order_id).strip("-") or "order"
        object_key = f"orders/{safe_order_slug}-{sha256[:12]}.pdf"
        artifact = self.storage.put_artifact(
            key=object_key,
            data=raw_pdf,
            content_type="application/pdf",
            expires_in=DEFAULT_PRESIGNED_EXPIRY_SECONDS,
        )

        self.logger.info(
            "Offloaded oversized NCLT order PDF to S3 presigned URL",
            order_id=resolved_order_id,
            size_bytes=len(raw_pdf),
            serialized_inline_bytes=serialized_size,
            threshold_bytes=self.inline_payload_threshold_bytes,
            delivery="s3_presigned",
            s3_key=artifact["key"],
        )

        return {
            "portal": self.PORTAL_NAME,
            "status": "ok",
            "delivery": "s3_presigned",
            "order_id": resolved_order_id,
            "page_count": page_count,
            "first_page_preview": first_page_preview,
            "size_bytes": len(raw_pdf),
            "sha256": sha256,
            "s3_key": artifact["key"],
            "download_url": artifact["download_url"],
            "expires_in_seconds": artifact["expires_in_seconds"],
        }

    def _derive_order_id(self, order_url: str | None) -> str | None:
        if not order_url:
            return None
        parsed = urlparse(order_url)
        tail = Path(parsed.path).stem
        return tail or None

    def _fetch_order_pdf_bytes(
        self,
        *,
        order_url: str | None,
        session_id: str | None,
    ) -> bytes:
        if self.mode == "sandbox":
            fixture_pdf = self._fixtures_dir / "sample_order.pdf"
            if not fixture_pdf.exists():
                raise ValidationError(
                    "Sandbox PDF fixture 'fixtures/sample_order.pdf' not found. "
                    "Run 'python fixtures/generate_fixtures.py' to generate it.",
                    portal=self.PORTAL_NAME,
                    endpoint="extract_order",
                )
            return fixture_pdf.read_bytes()

        if not order_url:
            raise ValidationError(
                "Query parameter 'order_url' is required in live mode.",
                portal=self.PORTAL_NAME,
                endpoint="extract_order",
            )

        parsed = urlparse(order_url)
        if parsed.scheme != "https" or parsed.netloc.lower() not in ("nclt.gov.in", "www.nclt.gov.in"):
            raise ValidationError(
                "order_url must target https://nclt.gov.in.",
                portal=self.PORTAL_NAME,
                endpoint="extract_order",
                details={"order_url": order_url},
            )

        cookies = self.session_store.load_cookies(session_id) if session_id else {}
        active_client = self._http_client
        owns_client = active_client is None
        if active_client is None:
            active_client = httpx.Client(timeout=20.0, follow_redirects=True)

        try:
            download_headers = {
                "User-Agent": CHROME_USER_AGENT,
                "Referer": WARMUP_URL,
                "Accept": "application/pdf,*/*;q=0.8",
            }
            if cookies:
                download_headers["Cookie"] = _format_cookie_header(cookies)
            response = active_client.get(
                order_url,
                headers=download_headers,
            )
            if response.status_code != 200:
                raise PortalSessionError(
                    f"NCLT order download failed with HTTP {response.status_code}.",
                    portal=self.PORTAL_NAME,
                    endpoint="extract_order",
                    details={"status_code": response.status_code},
                )
            return response.content
        finally:
            if owns_client:
                active_client.close()

    def get_cause_list(
        self,
        *,
        bench: str | None = None,
        date: str | None = None,
    ) -> dict[str, Any]:
        """Unverified cause-list endpoint: always refuses with UnverifiedEndpointError (501)."""
        self.enforce_endpoint_policy("get_cause_list")
        raise AssertionError("Unreachable: pending_capture endpoint must raise UnverifiedEndpointError")

    def submit_efiling(
        self,
        *,
        payload: dict[str, Any],
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Irreversible e-filing appeal endpoint.

        - Live mode: hard-blocked (403 IrreversibleActionBlockedError) even if dry_run=True.
        - Sandbox mode without dry_run=True: blocked (403 IrreversibleActionBlockedError).
        - Sandbox mode with dry_run=True: validates and returns the payload without network calls.
        """
        spec = self.enforce_endpoint_policy("submit_efiling", dry_run=dry_run)

        required_fields = (
            "bench",
            "case_type",
            "case_no",
            "case_year",
            "appellant",
            "respondent",
            "grounds",
        )
        missing = [
            field
            for field in required_fields
            if field not in payload or not str(payload[field]).strip()
        ]
        if missing:
            raise ValidationError(
                f"Missing required appeal field(s): {', '.join(missing)}",
                portal=self.PORTAL_NAME,
                endpoint="submit_efiling",
                details={"missing_fields": missing},
            )

        validated_payload = {
            "bench": str(payload["bench"]).strip(),
            "case_type": str(payload["case_type"]).strip(),
            "case_no": str(payload["case_no"]).strip(),
            "case_year": str(payload["case_year"]).strip(),
            "appellant": str(payload["appellant"]).strip(),
            "respondent": str(payload["respondent"]).strip(),
            "grounds": str(payload["grounds"]).strip(),
        }

        self.logger.info(
            "Inspected irreversible e-filing appeal payload in sandbox dry_run mode",
            mode=self.mode,
            endpoint=spec.name,
            dry_run=True,
            executed=False,
        )

        return {
            "portal": self.PORTAL_NAME,
            "endpoint": spec.name,
            "endpoint_status": spec.status,
            "irreversible": spec.irreversible,
            "dry_run": True,
            "executed": False,
            "validated_payload": validated_payload,
        }
