# PHISHPRINT API v1

The API is served locally on port 8000 by default. FastAPI's interactive
OpenAPI documentation is available at `/docs`.

## Analyze a URL

`POST /api/v1/analyze`

The endpoint accepts a JSON URL string of at most 8,192 characters. URLs must
be non-blank and use HTTP or HTTPS. The submitted URL is passed to the existing
offline parser and is never visited or resolved.

Response URL fields and all nested evidence text pass through centralized
redaction. `submitted_url` is therefore a display-safe representation, not an
exact copy of the input: URL userinfo is removed, query values and fragments
are replaced with `[REDACTED]`, and likely secret-bearing path segments are
redacted. Hostnames are normalized, with secret-like labels and opaque
token-shaped labels replaced by `[REDACTED]`. Ordinary safe path segments and
hostnames remain readable. Evidence text is checked for likely tokens,
credentials (including short values with common labels), email addresses, and
embedded URLs. Invalid or ambiguous URLs are represented only by `[REDACTED]`
when sanitization is requested.

Secret detection in arbitrary evidence is heuristic and cannot guarantee
detection of every secret, particularly unlabeled short or low-entropy values
and novel encodings. Do not treat sanitized output as proof that an input
contains no sensitive information. The API does not log submitted URLs, and
unexpected analysis failures return a generic error without the exception
message.

### Request

```json
{
  "url": "https://example.com/login"
}
```

### Successful response (illustrative values)

HTTP 200 includes the orchestration checks and the scorer's structured result.
An HTTP 200 response may have an `INCONCLUSIVE` verdict when one or more
required checks are missing, unavailable, or insufficient.
The identifiers, timestamps, scores, and findings in this example are
illustrative; actual values depend on the submitted URL and the checks that
complete.

```json
{
  "analysis_id": "12345678-1234-5678-1234-567812345678",
  "submitted_url": "https://example.com/",
  "normalized_url": "https://example.com/",
  "input_status": "valid",
  "analysis_status": "completed",
  "engine_results": [
    {
      "engine": "domain_intelligence",
      "status": "completed_no_findings",
      "finding_count": 0,
      "unavailable_reason": null,
      "error_type": null
    },
    {
      "engine": "url_obfuscation",
      "status": "completed_no_findings",
      "finding_count": 0,
      "unavailable_reason": null,
      "error_type": null
    }
  ],
  "findings": [],
  "risk_score": 0.0,
  "risk_classification": "LOW RISK",
  "verdict": "LOW RISK",
  "confidence": {
    "score": 82.5,
    "level": "HIGH",
    "components": {
      "check_record_coverage": 1.0,
      "analysis_coverage": 1.0,
      "engine_availability": 1.0,
      "evidence_quality": 0.5,
      "finding_reliability": 0.5
    }
  },
  "analyzed_at": "2026-01-01T00:00:00Z",
  "reasons": [
    "Risk score 0.00 maps to LOW RISK; configured boundaries are 30 and 60.",
    "No configured indicators were reported; this is not proof that the URL or website is legitimate.",
    "Required analysis coverage and evidence are sufficient for the stated risk classification."
  ],
  "recommended_actions": [
    "No configured indicators were found; independently verify unexpected destinations because absence of findings is not proof of safety."
  ],
  "limitations": [
    "Analysis uses offline heuristic indicators and does not verify site ownership or legitimacy.",
    "No DNS, HTTP, browser, or external reputation checks are performed.",
    "Risk weights are heuristic and are not calibrated probabilities."
  ]
}
```

Each finding includes its rule ID, category, severity, confidence, title,
explanation, evidence, recommended action, and source engines. The scoring
response adds evidence quality, severity weight, score contribution, and
duplicate aggregation notes. Confidence is a measure of analysis coverage
and evidence reliability; it is not a probability that the URL is malicious.

The score bands preserve Milestone 03B: `LOW RISK` below 30, `MEDIUM RISK`
from 30 to below 60, and `HIGH RISK` from 60 through 100. If required checks
or evidence are insufficient, `verdict` is `INCONCLUSIVE` even if a partial
numeric score is present. The API does not change the scorer's thresholds.

### Errors

Malformed or unsupported URLs return HTTP 422. Error responses include parser
error codes but never echo the submitted URL:

```json
{
  "detail": {
    "code": "invalid_url",
    "message": "The submitted value is not a valid supported HTTP(S) URL.",
    "errors": ["unsupported_scheme"]
  }
}
```

Empty, oversized, malformed JSON, and invalid request shapes return HTTP 422
with the same safe error envelope:

```json
{
  "detail": {
    "code": "invalid_request",
    "message": "Request validation failed.",
    "errors": []
  }
}
```

If a validated analysis result cannot be scored, the endpoint returns HTTP 500
with code `analysis_result_unavailable`; it does not invent a score.

### Engine flow and limitations

The route calls `URLAnalysisOrchestrator` once, then gives its `AnalysisResult`
to `RiskScorer`. It does not duplicate parsing, detection, finding
aggregation, or scoring. The centralized sanitizer is applied only to the
outbound response after scoring, so scoring continues to use the original
in-memory analysis result. An individual engine failure remains visible in
`engine_results` as `unavailable`; it does not generate a fabricated finding.
Insufficient coverage produces an `INCONCLUSIVE` verdict.

The endpoint is offline-first: it performs no DNS lookup, HTTP request, browser
visit, or external reputation query. Findings are heuristic indicators, not
proof of maliciousness or legitimacy. Authenticated requests are persisted
after centralized sanitization; anonymous requests remain analysis-only and
are not persisted. PDF, HTML, and JSON report generation is not part of this
API milestone.

## Authentication foundation (03D-A)

The backend also exposes local authentication endpoints at `/api/v1/auth`.
Registration, login, logout, and current-user lookup are documented in
[authentication.md](./authentication.md). Cookie-authenticated unsafe auth
requests require a signed CSRF cookie/header pair and an exact allowed Origin.
The analysis route remains available anonymously. When a valid session cookie
is present, the analysis is persisted under that session's authenticated user.
Anonymous analyses are not stored. Analysis history is documented below.
Cookie-authenticated POST requests must include the CSRF header obtained from
`GET /api/v1/auth/csrf`.

Persistence failures return a generic HTTP 503 response. Reuse of an analysis
identifier by a different owner returns HTTP 409 without disclosing the
existing owner's data. Database migrations remain an explicit operator action:
`python -m alembic upgrade head`.

## Analysis history (03D-D)

Every history endpoint requires an authenticated server-side session. The
owner is derived from that session; owner identifiers are neither accepted in
requests nor returned in history records. Queries are scoped by owner in the
database, and missing and other-owner analysis IDs share the same HTTP 404
response.

- `GET /api/v1/analyses` lists the current user's records. `limit` defaults to
  50 and is bounded to 1-100; `offset` defaults to 0 and is bounded to
  0-1,000,000. Results are ordered newest first by creation timestamp, then
  analysis ID descending. Optional `risk_classification` and `analysis_status`
  filters use the values already stored in the database. The response includes
  the filtered total, items, limit, and offset.
- `GET /api/v1/analyses/{analysis_id}` returns sanitized metadata, engine
  checks, findings, evidence, recommendations, and analysis timestamps.
- `DELETE /api/v1/analyses/{analysis_id}` deletes only the current user's
  record and returns HTTP 204. Database foreign-key cascades remove associated
  engine checks and findings. Cookie-authenticated DELETE requests require
  the signed CSRF cookie/header pair and an exact trusted Origin.

History responses use `Cache-Control: no-store`. No schema migration was
required; the existing owner and child foreign keys already support the API.
