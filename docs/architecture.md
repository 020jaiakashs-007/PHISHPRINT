# PHISHPRINT architecture

## Current implementation

The application has a React/TypeScript frontend, a FastAPI API, and a
framework-independent Python analysis package. It supports offline URL
parsing, domain and obfuscation indicators, orchestration, explainable risk
scoring and confidence, local user authentication, sanitized persistence for
authenticated analyses, and owner-scoped history list/detail/delete APIs.
Public analysis remains available without authentication. Report export
formats are not implemented.

## Runtime boundaries

- `frontend/` owns the React interface and calls the API through HTTP.
- `backend/app/` owns FastAPI routes, application configuration, and the HTTP
  boundary. Routes should validate requests and delegate work rather than
  contain analysis rules.
- `backend/phishprint_engine/` is an independent Python package. Its domain
  models describe analysis findings, results, and parsed URL components. Its
  application layer defines the analysis interface, orchestration service,
  and risk-scoring use case.
  URL parsing, domain intelligence, and URL-obfuscation analysis are pure
  domain operations and must not depend on FastAPI, the database, UI code,
  network access, or DNS.
- `backend/tests/` contains API and engine tests.

The engine owns URL analysis, rule evaluation, risk scoring, and verdict
selection. The backend orchestrates calls, persists sanitized results for
authenticated users, and exposes versioned API schemas. The frontend presents
those results rather than reproducing analysis logic.

The current parser uses Python's standard-library IDNA codec and `tldextract`
with its bundled Public Suffix List snapshot. Network fetching and local
caching are disabled, and private PSL entries are treated as suffixes. The
exact `tldextract` version is pinned so the bundled suffix data is deterministic.
If the PSL does not recognize a suffix, the parser marks its status as
`unknown` and does not infer a subdomain or registrable domain. IP addresses
are kept separate from DNS suffix classification.

Original input is retained exactly; callers should avoid logging it because it
may contain credentials or other sensitive values.

## Domain intelligence (Milestone 02B)

`domain.intelligence.analyze_domain` accepts an already validated
`URLParseResult`; it does not parse URLs or derive public suffixes itself.
Independent rules cover IP hosts, subdomain depth, Unicode/mixed-script
indicators, hostname structure, and configurable brand references. Each result
is a structured `Finding` with severity, confidence, evidence, and a
recommended action. Confidence describes the rule's indicator match, not the
probability that a URL is malicious. Findings are not a risk score or verdict.

Brand reference domains are configurable comparison seeds, not a verified
ownership allowlist. The starter list is intentionally limited; a brand match
is only an indicator, and regional domains or legitimate uses of brand-like
text can produce false positives. The Unicode visual skeleton covers a small,
explicit set of common Greek/Cyrillic and digit substitutions rather than
claiming comprehensive Unicode confusable detection.

## URL obfuscation (Milestone 02C)

`domain.intelligence.analyze_obfuscation` accepts an existing `URLParseResult`
and inspects its preserved input and extracted components. It does not reparse
the URL, resolve hosts, make requests, or execute decoded content. Invalid
parser results are accepted so malformed escapes and percent-encoded hostname
forms remain inspectable. Findings retain bounded token/offset evidence rather
than copying URL credentials or query values.

URL input is limited to 8,192 characters. Percent decoding defaults to three
passes and has a hard maximum of eight; callers may configure the depth within
that range. Any remaining escapes at the configured limit are reported without
further decoding. Numeric hostname indicators reuse the parser's IP flag and
do not repeat valid-IP classification. Encoding, userinfo, path, and query
patterns are indicators only; they do not produce a verdict or risk score.

## Unified analysis orchestration (Milestone 03A)

`application.URLAnalysisOrchestrator` accepts the submitted URL, calls the
existing parser once, and passes the same `URLParseResult` to the domain and
obfuscation engines. It builds a normalized URL using the parser's normalized
hostname and extracted components. Userinfo is omitted from this normalized
form and noted in `normalization_notes`; the exact submitted URL remains in
`submitted_url`. Invalid input is retained with `input_status` and
`input_errors`, not rewritten as a successful analysis.

Each engine has an `EngineCheck` state:

- `completed_with_findings`: the check ran and returned findings.
- `completed_no_findings`: the check ran and returned none. This is not a
  legitimacy or safety verdict.
- `unavailable`: input prevented the check or the engine failed. The reason
  and, for failures, exception type are exposed.

Engine calls and finding-schema validation are isolated per engine. If one
fails, its check is marked unavailable and the other engine still completes.
Failure details are logged without exception messages and are represented in
the result without returning internal exception text.

The aggregator merges findings with matching rule metadata, combines distinct
evidence, and records the contributing engine IDs in `source_engines`. Output
ordering is deterministic by severity and rule metadata. Runtime analysis IDs
and timestamps are generated per invocation; tests can inject stable factories
to verify deterministic content. `AnalysisResult` contains normalized input
status, per-engine checks, and unified findings. It remains unchanged by the
separate risk-scoring use case and does not contain a risk score or verdict.

The versioned FastAPI analysis endpoint is documented under Milestone 03C
below. The domain and obfuscation engines remain heuristic and offline, and
no findings are not evidence that a URL or website is legitimate.

## Evidence-based scoring (Milestone 03B)

`application.RiskScorer` consumes an `AnalysisResult` from Milestone 03A and
returns a separate `RiskAssessment`; it does not change or add score fields to
the 03A result. It makes no network requests and does not visit URLs. Findings
retain their rule IDs, explanation, evidence, recommendation, confidence, and
source engines in the assessment.

### Risk score

Each unique rule ID contributes once. Duplicate records are grouped by rule
ID, their distinct evidence and source engines are retained, and any severity
conflict is resolved using the highest severity. This prevents repeat copies
of a finding from multiplying its contribution.

The default severity weights are `info=0`, `low=15`, `medium=30`, and
`high=50` points. Evidence quality is based on the number of unique,
non-blank evidence strings after deduplication: one item uses factor `0.70`,
two use `0.85`, and three or more use `1.00`; no meaningful evidence uses
`0.00`. A finding contributes `severity weight × evidence factor`, rounded to
two decimal places. Those contributions are summed and capped at 100. Finding
confidence is not multiplied into this score; it is assessed independently.

`RiskScoringConfig` exposes severity weights, evidence factors, and
classification thresholds. The default numeric boundaries are:

- `0` to below `30`: `LOW RISK`
- `30` to below `60`: `MEDIUM RISK`
- `60` to `100`: `HIGH RISK`

The numerical classification can be provisional when checks are incomplete.
`RiskAssessment.verdict` is then `INCONCLUSIVE`, even if the partial numeric
score maps to a risk band.

### Confidence and inconclusive results

Confidence is a separate 0–100 measure with configurable `LOW`, `MEDIUM`, and
`HIGH` bands. Its default components are check-record coverage (15%),
completed analysis coverage (35%), availability among reported checks (15%),
evidence quality (20%), and finding reliability (15%). Finding reliability
uses the lowest confidence among duplicate records for a rule. When no
findings exist, evidence quality and finding reliability use a neutral 0.50;
this avoids treating the absence of findings as strong positive evidence.

The default verdict requires valid input, exactly one internally consistent
status for each required engine (`domain_intelligence` and
`url_obfuscation`), no unavailable or missing checks, confidence of at least
60, and evidence quality of at least 0.50. Missing, duplicate, inconsistent,
or unavailable check records and invalid input produce `INCONCLUSIVE`.
Structurally malformed analysis results also produce `INCONCLUSIVE` with no
numeric score, rather than a misleading zero.

No finding set or `LOW RISK` verdict proves that a URL or site is legitimate.
The assessment explicitly notes this limitation and provides finding-level
actions, missing-check information, and reasons for its result.

### Limitations

The weights and evidence-count factors are explainable heuristics, not
empirically calibrated probabilities. Confidence is a measure of available
analysis coverage and rule evidence, not the probability that a URL is
malicious. Grouping by rule ID assumes each configured rule ID represents one
indicator type; future rules that emit multiple independent events under one
ID may need a stable event identity.

## Unified Analysis API integration (Milestone 03C)

`POST /api/v1/analyze` is the HTTP boundary for URL analysis. Its request
schema accepts a non-blank URL string up to the parser's existing 8,192
character limit. The route delegates parsing and analysis to
`URLAnalysisOrchestrator` exactly once, rejects non-valid parser results with
HTTP 422, and passes valid `AnalysisResult` data to `RiskScorer`. It contains no
URL rules or scoring logic of its own.

The typed response combines the original submitted URL, normalized URL,
analysis ID and timestamp, per-engine `EngineCheck` records, scored findings
with evidence and source engines, risk score and classification, separate
confidence, verdict, reasons, recommended actions, and known limitations.
HTTP 200 means analysis completed as a request, not that every engine
completed: an unavailable engine is shown as such and results in an
`INCONCLUSIVE` verdict when coverage is insufficient. Invalid input produces
HTTP 422; request-validation errors do not echo user-supplied values.

The route and engines make no HTTP requests, DNS lookups, or external
reputation calls. URLs are not logged by the route. API request and response
examples and error behavior are in [api.md](./api.md). The public scanner and
authenticated workspace call this endpoint. Anonymous analysis results are
not persisted; results associated with a valid session are sanitized and
stored for the session owner.

## Configuration and local development

Pydantic Settings reads `PHISHPRINT_` environment variables and an optional
root `.env` file. CORS origins are configurable for local development and
should be restricted to trusted origins in deployed environments.

The API health route is `/api/v1/health`. The frontend development server runs
on port 5173 and the API defaults to port 8000.

## Authentication foundation (Milestone 03D-A)

The authentication API uses synchronous SQLAlchemy 2.x with SQLite and
Alembic migrations. The initial `0001_auth` migration creates `users` and
`auth_sessions`; schema changes are applied explicitly with
`python -m alembic upgrade head`, never at application startup. SQLite
foreign-key enforcement is enabled for every application and migration
connection.

Usernames are ASCII-only, trimmed and case-folded before uniqueness checks.
Passwords are hashed with Argon2id and rehashed after successful login if the
configured parameters change. Unknown usernames use a dummy Argon2id hash to
reduce timing differences; disabled accounts and invalid credentials return
the same generic login failure.

Sessions use random opaque cookie values. Only SHA-256 digests are stored in
`auth_sessions`; the cookie is HttpOnly, Secure, host-only, and SameSite=Lax.
Sessions have bounded expiry, are rotated on login, and are revoked on logout.
Cookie-authenticated unsafe authentication routes require the signed CSRF
cookie/header pair and an exact trusted Origin. The CSRF signing secret is
provided through `PHISHPRINT_CSRF_SECRET`.

Authentication endpoints are under `/api/v1/auth`: `GET /csrf`,
`POST /register`, `POST /login`, `POST /logout`, and `GET /me`. They do not
change the analysis route's response schema. Analysis requests remain
available anonymously; only requests with a valid authenticated session are
persisted. Analysis ownership is assigned from the authenticated session, not
from request data. The frontend obtains the CSRF cookie and sends the matching
header for unsafe cookie-authenticated requests. The account interface
supports registration, login, account information, and sign-out; profile
editing is not implemented.

## Centralized data sanitization (Milestone 03D-B)

`app.security.sanitization` provides reusable URL, text, and nested-payload
sanitization functions for API responses, logs, and future persistence
boundaries. The analysis route applies recursive sanitization after risk
scoring and before response validation. The original URL remains in memory
only while the existing parser, engines, and scorer run; the engine and scoring
algorithms are unchanged.

URL output removes userinfo, normalizes the hostname, redacts secret-like or
opaque token-shaped hostname labels, every non-empty query value and fragment,
and path segments that match sensitive labels, likely secrets, email
addresses, or opaque token patterns. Text sanitization checks nested evidence
and embedded URLs for common credential assignments, short values following
common secret labels, bearer/JWT-like values, emails, and long opaque tokens.
Percent decoding is bounded to eight passes and Unicode is normalized for
inspection. Inputs that are malformed or cannot be sanitized reliably fail
closed to a `[REDACTED]` marker.

These are heuristic rules and cannot guarantee discovery of every secret,
especially novel encodings, obfuscated Unicode confusables, or unlabeled short
low-entropy credentials. Sanitized output is not proof that data is free of
sensitive information. The sanitizer adds no external requests; persistence
must use the same service and validate the resulting complete response before
writing data.

## Secure analysis persistence (Milestone 03D-C)

The `0002_analysis_persistence` Alembic migration adds three tables:

- `analysis_records` stores an analysis ID, required `users.id` owner,
  sanitized submitted and normalized URL representations, risk and confidence
  assessments, analysis status, timestamps, reasons, actions, and limitations.
- `analysis_engine_checks` stores each engine's execution status and metadata.
- `analysis_findings` stores ordered findings, sanitized evidence and
  recommendations, source engines, and score contribution details.

Foreign keys cascade from users to their analyses and from analyses to their
engine checks and findings. Unique constraints prevent duplicate engine checks
and finding positions per analysis. Range, status, severity, and text-length
constraints complement validation through the existing `AnalysisResponse`
Pydantic schema. Indexes support owner/timestamp and owner/status/timestamp
access patterns for history queries.

`POST /api/v1/analyze` uses the existing optional authenticated-session
dependency. Anonymous requests run the same analysis but do not write to the
database. For authenticated requests, the API response is sanitized, then the
persistence service sanitizes and validates it again before constructing
database rows. The owner ID comes only from the resolved `User` session
identity. Analysis records, engine checks, and findings are committed in one
transaction; failures roll back and return a generic database error. Repeated
insertion of the same analysis ID for the same owner is idempotent, while an
ID already owned by another user is rejected without changing ownership.

Migrations are applied explicitly with `python -m alembic upgrade head`;
application startup does not create or migrate tables. No raw submitted URL,
session token, password, or unredacted evidence is intentionally stored.
Sanitization remains heuristic, so this is not a guarantee that every
previously unknown secret format will be removed. Owner-scoped history listing,
retrieval, and deletion are implemented. Report export endpoints are not
implemented.

Rate limiting is bounded but process-local. A multi-worker deployment should
also configure rate limits at a trusted reverse proxy. This milestone is not
a production readiness claim; see [authentication.md](./authentication.md)
for setup and limitations.
