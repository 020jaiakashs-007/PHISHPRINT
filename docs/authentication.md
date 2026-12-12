# Authentication and sessions

PHISHPRINT has local username/password authentication backed by SQLite.
Analysis persistence and owner-scoped history endpoints are described in
[api.md](./api.md). The `POST /api/v1/analyze` endpoint remains available
anonymously.

## Database setup

The default database URL is `sqlite:///./phishprint.db`, configurable with
`PHISHPRINT_DATABASE_URL`. The application never creates or migrates tables at
startup. From the project root, run:

```powershell
python -m alembic upgrade head
python -m alembic current
```

Migration `0001_auth` creates `users` and `auth_sessions`. For a disposable
development database, `python -m alembic downgrade base` removes these tables.
Back up a database before applying migrations in any shared environment.

SQLite foreign-key checks are enabled on application and migration
connections. The session table has a cascading user foreign key, a token-hash
constraint, expiration constraint, and indexes for user lookup and cleanup.
Usernames are ASCII-only, trimmed, case-folded, and unique. Usernames and
password hashes are validated in the API and constrained by the database.

## Endpoints

- `GET /api/v1/auth/csrf` initializes a signed CSRF cookie.
- `POST /api/v1/auth/register` creates a username and Argon2id password hash.
  Registration does not automatically create a session.
- `POST /api/v1/auth/login` verifies credentials and issues a new session.
- `POST /api/v1/auth/logout` revokes the current session and clears its cookie.
- `GET /api/v1/auth/me` returns the authenticated user or HTTP 401.

Registration and login bodies use `{ "username": "...", "password": "..." }`.
New passwords must be 12-128 characters. Usernames are 3-32 ASCII letters,
digits, periods, underscores, or hyphens, beginning with a letter or digit.
Login failures use the same generic response for unknown, disabled, or
incorrect credentials.

The session cookie is named `__Host-phishprint_session`, is HttpOnly, Secure,
host-only, Path `/`, and SameSite=Lax. Its opaque random value is held only by
the browser and request process; SQLite stores only its SHA-256 digest.
Sessions expire after eight hours by default. Login revokes any prior session
cookie before issuing a replacement. Logout marks the server-side session
revoked.

Unsafe authentication endpoints require a valid signed double-submit CSRF
cookie and `X-CSRFToken` header. They also require an exact `Origin` match from
`PHISHPRINT_CORS_ORIGINS`. The CSRF secret is supplied through
`PHISHPRINT_CSRF_SECRET` and must be at least 32 characters. Generate one
locally with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Do not commit the generated secret. Browser clients must first request the
CSRF endpoint, read the non-HttpOnly CSRF cookie, and send its value in the
header for registration, login, and logout. The HttpOnly session cookie must
never be copied into JavaScript storage.

Login and registration have bounded, process-local sliding-window limits,
and password hashing work is limited to four concurrent operations. This
avoids permanent account lockouts and bounds per-process Argon2 memory use.
Deployments with multiple worker processes should also apply rate limits at a
trusted reverse proxy.

## Frontend integration and limitations

The frontend supports registration, login, logout, current-account display,
and protected workspace routes. It obtains the CSRF cookie and sends the
matching header for registration, login, and logout. The HttpOnly session
cookie is not copied into JavaScript storage. Profile editing, email
verification, password recovery, and MFA are not implemented.

Rate limits are process-local. HTTPS and a strong, stable CSRF secret are
deployment requirements. This implementation has not been declared
production-ready.
