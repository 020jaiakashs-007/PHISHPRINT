# PHISHPRINT


PHISHPRINT is an explainable phishing URL investigation and risk assessment
application. The backend provides an offline URL analysis API combining the
domain-intelligence, URL-obfuscation, orchestration, and risk-scoring
milestones, authenticated analysis persistence, and analysis-history APIs.
PDF, HTML, and JSON report generation are not implemented.

## Project layout

```text
frontend/                 React, TypeScript, Vite, Tailwind CSS, and Vitest
backend/app/               FastAPI application and HTTP API
backend/phishprint_engine/  Framework-independent analysis package
backend/tests/              Python API and engine tests
docs/                       Project architecture and development notes
```

## Prerequisites

- Node.js 20.19+ or 22.12+
- Python 3.9+

## Frontend setup

```powershell
cd frontend
Copy-Item .env.example .env.local
npm install
npm run dev
```

The development server binds to `127.0.0.1:5173` and may use
`127.0.0.1:5174` if that port is occupied. These exact origins are allowed by
the default backend development configuration.
The Vite development proxy sends `/api` requests to
`http://127.0.0.1:8000` by default. Set `PHISHPRINT_API_PROXY_TARGET` in
`frontend/.env.local` to override it. For a deployed frontend, configure
the web server to proxy `/api` to the backend on the same host as the
frontend. Browser authentication relies on a host-only CSRF cookie that the
frontend reads, so authentication against a different API host is not
supported. A separate `VITE_PHISHPRINT_API_BASE_URL` may be used for public
analysis requests, but does not enable cross-host authentication.

Run the frontend checks:

```powershell
npm run build
npm run test
```

## Backend setup

From the project root, create and activate a virtual environment:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
$csrfSecret = python -c "import secrets; print(secrets.token_urlsafe(48))"
Add-Content .env "PHISHPRINT_CSRF_SECRET=$csrfSecret"
```

If PowerShell prevents activation, run
`Set-ExecutionPolicy -Scope Process RemoteSigned` in that terminal and activate
the environment again.

Start the API from the project root:

```powershell
python -m uvicorn app.main:app --app-dir backend --reload
```

The health endpoint is `http://127.0.0.1:8000/api/v1/health`. Interactive API
documentation is available at `http://127.0.0.1:8000/docs`.
The URL analysis endpoint is `POST http://127.0.0.1:8000/api/v1/analyze`;
request, response, and error examples are in [docs/api.md](./docs/api.md).
Authentication routes and migration instructions are in
[docs/authentication.md](./docs/authentication.md).

Authenticated analysis history supports listing with pagination and
classification/status filters, retrieving one analysis, and deleting one
owned analysis. See [docs/api.md](./docs/api.md) for the API contract. The
frontend provides optional login/registration, protected workspace routes, and
an authenticated paginated history list with investigation detail views.
Public URL analysis remains available without authentication, while analyses
submitted with a valid server session are persisted under the server-resolved
account.

Apply database migrations explicitly before using authentication routes:

```powershell
python -m alembic upgrade head
python -m alembic current
```

The application does not create or migrate database tables at startup. The
development SQLite database is `phishprint.db` in the project root and is
ignored by Git. Authentication cookies are Secure; use HTTPS for browser-based
authentication outside browser loopback development behavior.

Run the backend tests from the project root:

```powershell
python -m pytest
```

## Configuration

Copy `.env.example` to `.env` for local settings. Configuration supports the
application name, API prefix, SQLite URL, and allowed frontend origins.
`PHISHPRINT_CORS_ORIGINS` accepts a JSON array of exact origins; production
deployments should override it with their trusted frontend origins.
`PHISHPRINT_CSRF_SECRET` is required at API startup and must be generated
locally. Do not put credentials or generated secrets in `.env.example` or
commit a local `.env`.

## Milestone 01 scope

- Responsive, black-and-crimson branded frontend shell
- FastAPI application, Pydantic settings, local-development CORS, and health check
- Independent engine package with initial finding/result models and an analyzer
  interface
- Frontend and backend test/build configuration

The frontend includes the public analysis workflow and optional authentication
foundation. Dashboard summaries and interactive history/detail screens remain
future work; no dashboard metrics are fabricated.

