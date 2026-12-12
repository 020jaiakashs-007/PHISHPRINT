# PHISHPRINT

**Investigate suspicious URLs through explainable, offline analysis.**

PHISHPRINT is an open-source URL investigation application with a React
frontend and a FastAPI backend. It examines URL structure and configured
heuristic indicators, explains the evidence, and distinguishes risk
classification from analysis confidence. It does not open the destination
website.

Analysis is an aid to investigation, not proof that a URL is malicious or
legitimate. A low-risk result is not a guarantee of safety.

## What it does

### Implemented

- Public HTTP(S) URL analysis without requiring an account.
- Offline URL parsing, hostname/domain indicators, and URL-obfuscation checks.
- Explainable findings, risk scoring, a separate confidence assessment,
  engine status, limitations, and recommended actions.
- Optional username/password registration and sign-in using server-managed
  sessions and CSRF protection.
- Persistence of sanitized analysis results for authenticated users.
- Owner-scoped investigation history, detail retrieval, filtering, pagination,
  and deletion.
- Responsive frontend pages for analysis, reports, dashboard, history, and
  account information.
- Explicit Alembic migrations for SQLite.

### Not implemented

- DNS, HTTP, browser, certificate, or external reputation checks.
- PDF, HTML, or JSON report exports.
- Email verification, password recovery, MFA, or profile editing.
- Production deployment automation or a production-readiness guarantee.

## Technology

- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS, Vitest.
- **Backend:** Python, FastAPI, Pydantic Settings, SQLAlchemy 2, Alembic.
- **Analysis:** standalone Python engine package, `tldextract` with a bundled
  Public Suffix List snapshot, and Argon2id password hashing.
- **Database:** SQLite by default.

## Architecture

```text
Browser
  └── React application
       └── /api proxy (development) or same-origin reverse proxy (deployment)
            └── FastAPI routes
                 ├── URL analysis orchestrator and scoring
                 ├── authentication and session services
                 └── sanitized persistence and owner-scoped history
                      └── SQLAlchemy → SQLite
```

`backend/phishprint_engine/` contains framework-independent parsing,
indicator, orchestration, and scoring logic. `backend/app/` owns HTTP routes,
configuration, authentication, and persistence. The frontend presents API
responses and does not implement a separate scoring algorithm.

See [docs/architecture.md](docs/architecture.md),
[docs/api.md](docs/api.md), and
[docs/authentication.md](docs/authentication.md) for implementation details.

## Project layout

```text
backend/
  app/                       FastAPI routes, services, configuration
  migrations/                Alembic environment and schema revisions
  phishprint_engine/         URL parsing, findings, orchestration, scoring
  tests/                     Backend tests
frontend/
  src/                       React pages, components, API clients, tests
  .env.example               Frontend environment placeholders
docs/                        Architecture, API, and authentication
.env.example                 Safe backend configuration example
requirements.txt             Python dependencies
```

## Requirements

- Python 3.9 or later.
- Node.js 20.19+ or 22.12+.
- npm.

## Local setup

The commands below use PowerShell from the repository root.

### Backend

Create a virtual environment and install dependencies:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Generate a private CSRF signing secret and add it to the local `.env` file:

```powershell
$csrfSecret = python -c "import secrets; print(secrets.token_urlsafe(48))"
Add-Content .env "PHISHPRINT_CSRF_SECRET=$csrfSecret"
```

Never commit `.env` or share the generated secret. The default database URL is
`sqlite:///./phishprint.db`; its relative path is resolved from the process
working directory. The application does not create or migrate database
tables at startup. Apply migrations explicitly from the repository root:

```powershell
python -m alembic upgrade head
python -m alembic current
```

Start the API from the repository root:

```powershell
python -m uvicorn app.main:app --app-dir backend --reload
```

The API listens on `http://127.0.0.1:8000` by default. Health and interactive
OpenAPI documentation are available at `/api/v1/health` and `/docs`.

### Frontend

In another terminal:

```powershell
Set-Location frontend
if (-not (Test-Path .env.local)) { Copy-Item .env.example .env.local }
npm ci
npm run dev
```

Vite serves the frontend on `http://127.0.0.1:5173` by default and proxies
`/api` to `http://127.0.0.1:8000`. Set
`PHISHPRINT_API_PROXY_TARGET` in `frontend/.env.local` to change the proxy
target. If the frontend uses a different origin, configure that exact origin
in the backend's `PHISHPRINT_CORS_ORIGINS` JSON array. Browser authentication
expects the API to be same-origin or behind a same-origin proxy so the
host-only CSRF cookie can be read; cross-host public analysis can be configured
separately with `VITE_PHISHPRINT_API_BASE_URL`.

## Configuration

Backend settings use the `PHISHPRINT_` prefix and can be supplied through
environment variables or the root `.env` file. `.env.example` contains
non-secret defaults. Common settings include:

| Setting | Purpose |
| --- | --- |
| `PHISHPRINT_APP_NAME` | API service name |
| `PHISHPRINT_API_V1_PREFIX` | Versioned API prefix |
| `PHISHPRINT_DATABASE_URL` | SQLAlchemy database URL |
| `PHISHPRINT_CORS_ORIGINS` | JSON array of allowed frontend origins |
| `PHISHPRINT_CSRF_SECRET` | Locally generated CSRF signing secret, at least 32 characters |

Frontend settings are documented in `frontend/.env.example`. Do not put
credentials or secrets in either example file.

## Analysis and data handling

`POST /api/v1/analyze` accepts a URL and runs the configured offline analysis
engines. PHISHPRINT does not visit the URL, perform DNS lookups, or query
external reputation services. Findings are heuristic indicators; scoring
thresholds and confidence are not calibrated probabilities.

Anonymous requests are analyzed but not persisted. When a valid server-managed
session is present, the sanitized result is saved for that account.
Authentication uses Argon2id password hashes, opaque server-managed sessions,
and CSRF protection for unsafe cookie-authenticated requests. The browser
does not store session secrets in local storage.

The API endpoints are:

- `GET /api/v1/health`
- `POST /api/v1/analyze`
- `GET /api/v1/auth/csrf`
- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/logout`
- `GET /api/v1/auth/me`
- `GET /api/v1/analyses`
- `GET /api/v1/analyses/{analysis_id}`
- `DELETE /api/v1/analyses/{analysis_id}`

Request/response shapes, filters, and error behavior are in
[docs/api.md](docs/api.md). Authentication and database details are in
[docs/authentication.md](docs/authentication.md).

## Tests and checks

From the repository root:

```powershell
python -m compileall -q backend
python -m pytest
```

From `frontend/`:

```powershell
npm run test
npm run build
```

## Deployment prerequisites

No deployment configuration is included. Before exposing an instance, an
operator must choose and configure a production ASGI deployment, HTTPS,
trusted CORS origins, a private stable CSRF secret, database backup and
migration procedures, and reverse-proxy rate limiting for multi-worker
deployments. The default SQLite setup and process-local rate limits are aimed
at local/single-process use, not a production scale claim.

## Limitations and roadmap

The analyzer is offline and heuristic; it cannot establish ownership,
reputation, or the safety of a destination. Its sanitizer is heuristic and
cannot guarantee removal of every unknown secret format. Authentication does
not currently include email verification, password recovery, MFA, or profile
editing. Report exports and live intelligence integrations are not available.

Potential future work (not currently implemented) includes configurable
external intelligence integrations, account recovery and stronger account
management, and additional report formats. Such work must preserve the public
scanner and clearly distinguish evidence from conclusions.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development and pull request
workflow. Security issue reporting guidance is in [SECURITY.md](SECURITY.md).

## License

No `LICENSE` file has been selected or included. The repository should not be
treated as licensed for redistribution or reuse; obtain permission from the
owner until a license is chosen.
