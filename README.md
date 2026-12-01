# claw-tribunal-integrations

![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![AWS Lambda](https://img.shields.io/badge/AWS-Lambda%20%2B%20API%20Gateway-FF9900?logo=amazonaws&logoColor=white)
![Offline Tests](https://img.shields.io/badge/pytest-19%20passing%20(offline)-2ea44f?logo=pytest&logoColor=white)
![Architecture](https://img.shields.io/badge/architecture-stateless%20%7C%20least--privilege-1f6feb)

A production-grade, stateless **Python 3.12** microservice on **AWS Lambda + API Gateway** that wraps India's **National Company Law Tribunal (NCLT)** public case search portal (`https://nclt.gov.in`) behind a strictly typed, honest, and auditable REST API.

---

## Key Engineering Highlights

- **Exact Reverse-Engineered NCLT Protocol:** Implements the verified Drupal `SSESS...` session warmup, Base64-encoded form payload, plaintext CAPTCHA binding, and BeautifulSoup4 table parser—including the pre-31-August-2021 `<td colspan="6">` archive notice and missing-table session failure detection.
- **Strict Honesty & Safety Guardrails (`core/adapter.py`):** Every endpoint declares `EndpointSpec(name, status, irreversible)`. Unverified (`pending_capture`) endpoints refuse with **HTTP `501 Not Implemented`** instead of fabricating stubs. Irreversible actions are hard-blocked (**HTTP `403 Forbidden`**) in `live` mode and permit only `dry_run: true` payload validation in `sandbox` mode.
- **Truly Stateless Lambda Execution:** Zero module-level session globals. Drupal `SSESS...` cookies are externalized to **DynamoDB** with an epoch `ttl` attribute (enforced both by DynamoDB TTL and synchronously on read) and an instance-scoped `InMemorySessionStore` for offline testing.
- **AWS Lambda 6 MB Payload Guard:** Extracts PDF page counts and first-page text previews via **PyMuPDF (`pymupdf`)** and checks the exact serialized JSON byte length (after ~33% Base64 expansion) against a **`5.2 MB`** ceiling—automatically offloading larger orders to a private S3 bucket with a **300-second presigned URL** and **1-day lifecycle expiration**.
- **Defense-in-Depth Security:** API Gateway enforces `AWS_IAM` SigV4 + `x-api-key` usage plans, IAM policies are scoped strictly to exact resource ARNs/prefixes, `order_url` downloads enforce `https://nclt.gov.in` host validation, and CloudWatch JSON logs recursively redact cookies, CSRF tokens, credentials, and CAPTCHA inputs while masking `session_id`.

---

## Architecture

```mermaid
flowchart LR
    Client["Client (SigV4 + x-api-key)"] --> APIGW["Amazon API Gateway<br/>(AWS_IAM + UsagePlan)"]
    APIGW --> Lambda["AWS Lambda (Python 3.12)<br/>handler.py (Stateless)"]
    Lambda --> Adapter["NCLTAdapter<br/>portals/nclt.py"]
    Adapter --> Policy["EndpointSpec Policy<br/>verified / pending_capture / irreversible"]
    Adapter --> DDB["Amazon DynamoDB<br/>SSESS Cookies + TTL"]
    Adapter --> S3["Private Amazon S3<br/>orders/* (1-day expiry)<br/>300s Presigned URLs"]
    Adapter --> Secrets["AWS Secrets Manager<br/>Portal Config"]
    Adapter --> CW["Amazon CloudWatch<br/>Redacted JSON Logs"]
    Adapter --> NCLT["https://nclt.gov.in<br/>Drupal Case Portal"]
```

---

## Reverse-Engineered NCLT Portal Protocol

Live HAR inspection of `https://nclt.gov.in` established the exact wire specification implemented in [`portals/nclt.py`](portals/nclt.py):

### 1. Session Warmup & Required Headers

| Step | Method & URL | Purpose |
| :--- | :--- | :--- |
| **Warmup** | `GET https://nclt.gov.in/case-number-wise` | Initializes Drupal PHP session cookie (`SSESS<hash>=<token>`). |
| **Search** | `POST https://nclt.gov.in/case-number-wise-search` | Submits `application/x-www-form-urlencoded` payload bound to active `SSESS...` cookie. |

Required headers on upstream requests:
- `User-Agent`: Desktop Chrome `User-Agent`
- `Origin`: `https://nclt.gov.in`
- `Referer`: `https://nclt.gov.in/case-number-wise`
- `Accept`: `text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8`
- `Content-Type`: `application/x-www-form-urlencoded` (on `POST`)

### 2. Form Payload Encoding

| Field | Encoding | Example Input | Wire Value |
| :--- | :--- | :--- | :--- |
| `bench` | Base64 (UTF-8) | `"amravati"` | `"YW1yYXZhdGk="` |
| `case_type` | Base64 (UTF-8) | `"cp_ib"` | `"Y3BfaWI="` |
| `case_no` | Base64 (UTF-8) | `"123"` | `"MTIz"` |
| `case_year` | Base64 (UTF-8) | `"2018"` | `"MjAxOA=="` |
| `captcha_input` | **Plaintext** | `"X7K9P2"` | `"X7K9P2"` (bound to `SSESS...` cookie) |

### 3. HTML Response Parsing & Edge Cases

Target selector: `div.nclt-results-table table.table-bordered`

- **Active Post-Aug-2021 Cases (6 columns):** Parses `S. No`, `Filing No.`, `Case No`, `Petitioner Vs. Respondent`, `Filing Date`, and `Status`.
- **Pre-31-August-2021 Archive Edge Case:** When NCLT returns `200 OK` with a single `<td colspan="6">` containing `"prior to 31 August,2021"`, the parser returns cleanly without an `IndexError`:
  ```json
  {
    "portal": "nclt",
    "status": "archived_pre_aug_2021",
    "archive_url": "https://nclt.gov.in/archive/",
    "records": []
  }
  ```
- **Session / CAPTCHA Failure Edge Case:** If `div.nclt-results-table table.table-bordered` is missing in a `200 OK` response, the adapter raises `PortalSessionError` (mapped to **HTTP `502`**).

---

## Endpoint Verification Matrix & API Reference

All portal actions are declared in `NCLTAdapter.ENDPOINTS`. Unverified endpoints never fabricate mock data.

| Method | Route | Adapter Method | Verification Status | Irreversible | Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `POST` | `/nclt/cases/search` | `search_cases` | `verified` | `false` | Encodes search fields, persists `SSESS...` cookies via `SessionStore`, parses HTML results table. |
| `GET` | `/nclt/orders/extract` | `extract_order` | `verified` | `false` | Extracts page count & first-page text with PyMuPDF; returns inline Base64 (`<= 5.2 MB`) or 300s S3 presigned URL (`> 5.2 MB`). |
| `GET` | `/nclt/cause-list` | `get_cause_list` | `pending_capture` | `false` | Refuses with **HTTP `501 Not Implemented`** (`{"error": "pending_capture", ...}`). |
| `POST` | `/nclt/efiling/appeal` | `submit_efiling` | `pending_capture` | `true` | Hard-blocked (**HTTP `403`**) in `live` mode. In `sandbox`, requires `dry_run: true` for validated payload inspection (no network calls). |
| `GET` | `/health` | — | service | `false` | Returns active `PORTAL_MODE` and machine-readable endpoint verification matrix. |

### Sample Payloads

<details>
<summary><strong>POST /nclt/cases/search</strong> (200 OK — Active Case & Archive Edge Case)</summary>

Request:
```json
{
  "bench": "amravati",
  "case_type": "cp_ib",
  "case_no": "123",
  "case_year": "2023",
  "captcha_input": "ABCD12",
  "session_id": "sess-client-001"
}
```

Response (`200 OK`):
```json
{
  "portal": "nclt",
  "status": "ok",
  "records": [
    {
      "s_no": "1",
      "filing_no": "2809101001232023",
      "case_no": "CP (IB)/123/9/AMR/2023",
      "petitioner_vs_respondent": "Apex Industrial Components Pvt. Ltd. Vs. Deccan Infra Projects Ltd.",
      "filing_date": "14-03-2023",
      "status": "Pending"
    }
  ]
}
```

</details>

<details>
<summary><strong>GET /nclt/orders/extract</strong> (200 OK — Inline Base64 vs S3 Presigned Fallback)</summary>

When serialized JSON is `<= 5.2 MB`:
```json
{
  "portal": "nclt",
  "status": "ok",
  "delivery": "inline_base64",
  "order_id": "ord-2024-001",
  "page_count": 3,
  "first_page_preview": "NATIONAL COMPANY LAW TRIBUNAL\nAMRAVATI BENCH...",
  "size_bytes": 2455,
  "sha256": "...",
  "pdf_base64": "JVBERi0xLjcK..."
}
```

When serialized JSON exceeds `5.2 MB`:
```json
{
  "portal": "nclt",
  "status": "ok",
  "delivery": "s3_presigned",
  "order_id": "large-order-999",
  "page_count": 42,
  "first_page_preview": "NATIONAL COMPANY LAW TRIBUNAL...",
  "size_bytes": 4102144,
  "sha256": "...",
  "s3_key": "orders/large-order-999-a1b2c3d4e5f6.pdf",
  "download_url": "https://<bucket>.s3.ap-south-1.amazonaws.com/orders/...",
  "expires_in_seconds": 300
}
```

</details>

<details>
<summary><strong>GET /nclt/cause-list</strong> (501 Not Implemented) &amp; <strong>POST /nclt/efiling/appeal</strong> (403 / Sandbox Dry Run)</summary>

`GET /nclt/cause-list` -> `501 Not Implemented`:
```json
{
  "error": "pending_capture",
  "message": "Endpoint 'get_cause_list' has not been captured and verified against live traffic (status: pending_capture).",
  "portal": "nclt",
  "endpoint": "get_cause_list",
  "details": {
    "status": "pending_capture",
    "mode": "sandbox"
  }
}
```

`POST /nclt/efiling/appeal` with `"dry_run": true` in `sandbox` -> `200 OK` (in `live` mode -> `403 Forbidden`):
```json
{
  "portal": "nclt",
  "endpoint": "submit_efiling",
  "endpoint_status": "pending_capture",
  "irreversible": true,
  "dry_run": true,
  "executed": false,
  "validated_payload": {
    "bench": "amravati",
    "case_type": "cp_ib",
    "case_no": "123",
    "case_year": "2023",
    "appellant": "Apex Industrial Components Pvt. Ltd.",
    "respondent": "Deccan Infra Projects Ltd.",
    "grounds": "Procedural irregularity in interim order."
  }
}
```

</details>

---

## AWS Lambda Design Decisions

1. **Stateless Session Persistence:** Lambda containers scale horizontally and recycle unpredictably. `DynamoDBSessionStore` stores `{session_id, cookies_json, updated_at, ttl}` with `ConsistentRead=True` and checks `ttl` synchronously on read to eliminate DynamoDB's asynchronous TTL deletion lag.
2. **6 MB Payload Ceiling (`5.2 MB` Serialized Threshold):** AWS Lambda caps synchronous invocation responses at 6 MB (`6,291,456` bytes), and Base64 expands binary PDFs by ~33% (so a ~4.0 MB raw PDF becomes ~5.33 MB encoded). Measuring the exact UTF-8 serialized JSON size before responding prevents runtime 502 truncation errors while keeping small orders zero-hop.
3. **Structured CloudWatch Log Redaction:** [`core/logger.py`](core/logger.py) recursively scrubs `cookie`, `set-cookie`, `x-csrf-token`, `authorization`, `password`, `captcha_input`, `api-key`, and inline `SSESS...=...` patterns across nested dicts/lists, and masks `session_id` (e.g., `nclt***5b4a`).
4. **Least-Privilege IAM:** [`iam_policy.json`](iam_policy.json) and [`template.yaml`](template.yaml) scope permissions strictly to the single DynamoDB table ARN, the S3 `orders/*` object prefix, the Secrets Manager secret ARN, and the function's CloudWatch LogGroup ARN.

---

## Repository Structure

```text
claw-tribunal-integrations/
├── core/
│   ├── adapter.py           # PortalAdapter ABC, EndpointSpec, honesty & irreversibility errors
│   ├── logger.py            # CloudWatch JSON logger with recursive redaction & session_id masking
│   ├── secrets.py           # SecretsProvider (AWS Secrets Manager / sandbox env & mock)
│   ├── session_store.py     # Stateless SessionStore (DynamoDB TTL / InMemory)
│   └── storage.py           # ArtifactStorage (S3 put_object + 300s presigned URL / sandbox mock)
├── portals/
│   └── nclt.py              # NCLT HTTP protocol, BS4 parser, PyMuPDF extractor, 5.2 MB guard
├── fixtures/
│   ├── nclt_archive_result.html
│   ├── nclt_valid_result.html
│   └── generate_fixtures.py # Generates fixtures/sample_order.pdf via PyMuPDF
├── events/
│   └── search_event.json    # Sample API Gateway proxy event for sam local invoke
├── scripts/
│   └── deploy.sh            # sam build, sam local invoke verification, sam deploy
├── tests/
│   └── test_nclt_service.py # 19 offline unit & integration tests (PORTAL_MODE=sandbox)
├── handler.py               # AWS Lambda + API Gateway REST proxy entrypoint
├── template.yaml            # AWS SAM template (API GW, Lambda, DynamoDB TTL, Private S3)
├── Dockerfile               # public.ecr.aws/lambda/python:3.12 container image
├── iam_policy.json          # Least-privilege IAM policy document
├── pyproject.toml
└── requirements.txt
```

---

## Local Setup & Offline Testing

The entire test suite runs **100% offline** in `PORTAL_MODE=sandbox` with zero AWS credentials or network access required.

```bash
# 1. Create a Python 3.12 virtual environment and install dependencies
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# 2. Generate the multi-page PyMuPDF sample order fixture
python fixtures/generate_fixtures.py

# 3. Run the offline pytest suite
pytest
```

Using `uv`:
```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python fixtures/generate_fixtures.py
.venv/bin/pytest
```

---

## AWS Deployment

### Environment Variables

| Variable | Values | Description |
| :--- | :--- | :--- |
| `PORTAL_MODE` | `sandbox` \| `live` | `sandbox` serves offline fixtures; `live` calls `https://nclt.gov.in` + AWS DynamoDB/S3/Secrets Manager. |
| `SESSION_TABLE_NAME` | DynamoDB table name | Table with partition key `session_id` (`S`) and TTL enabled on `ttl`. |
| `ARTIFACTS_BUCKET` | Private S3 bucket | Stores oversized PDF orders under `orders/` with 1-day lifecycle expiration. |
| `SECRET_ARN` | Secrets Manager ARN | Optional portal configuration/credentials secret. |
| `LOG_LEVEL` | `DEBUG`\|`INFO`\|`WARNING`\|`ERROR` | Structured JSON logger verbosity (default `INFO`). |

### Option A: AWS SAM CLI (`scripts/deploy.sh`)

```bash
# Build inside Lambda Python 3.12 container and verify locally in sandbox mode
./scripts/deploy.sh build
./scripts/deploy.sh local-verify

# Deploy to AWS (start in sandbox mode, then switch to live after smoke tests)
STACK_NAME=claw-tribunal-integrations \
AWS_REGION=ap-south-1 \
STAGE_NAME=prod \
PORTAL_MODE=sandbox \
  ./scripts/deploy.sh deploy
```

### Option B: Lambda Container Image (`Dockerfile`)

```bash
docker build -t claw-tribunal-integrations:latest .
```
