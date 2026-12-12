from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from argon2 import PasswordHasher, Type
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from sqlite3 import Connection as SQLiteConnection

from app.api.v1.routes.auth import SESSION_COOKIE_NAME, rate_limiter
from app.db import get_db
from app.main import app
from app.models.auth import AuthSession, User

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_CSRF_COOKIE_NAME = "__Host-phishprint_csrf"
_CSRF_HEADER_NAME = "x-csrftoken"


@pytest.fixture
def auth_client(tmp_path):
    database_path = tmp_path / "auth.sqlite3"
    database_url = f"sqlite:///{database_path.as_posix()}"
    alembic_config = Config(str(_PROJECT_ROOT / "alembic.ini"))
    alembic_config.attributes["database_url"] = database_url
    command.upgrade(alembic_config, "head")

    engine = create_engine(
        database_url,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(
        dbapi_connection: SQLiteConnection,
        _connection_record: object,
    ) -> None:
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    def override_db():
        with Session(engine) as session:
            yield session

    app.dependency_overrides.clear()
    app.dependency_overrides[get_db] = override_db
    rate_limiter.reset()
    with TestClient(app, base_url="https://testserver") as client:
        yield client, engine
    app.dependency_overrides.clear()
    engine.dispose()


def _initialize_csrf(client: TestClient) -> str:
    response = client.get("/api/v1/auth/csrf")
    assert response.status_code == 204
    token = client.cookies.get(_CSRF_COOKIE_NAME)
    assert token
    return token


def _csrf_headers(token: str) -> dict[str, str]:
    return {
        _CSRF_HEADER_NAME: token,
        "Origin": "http://127.0.0.1:5173",
    }


def _register(client: TestClient, username: str = "analyst01"):
    csrf_token = _initialize_csrf(client)
    return client.post(
        "/api/v1/auth/register",
        headers=_csrf_headers(csrf_token),
        json={"username": username, "password": "Correct Horse Battery 7!"},
    )


def _login(
    client: TestClient,
    username: str = "analyst01",
    password: str = "Correct Horse Battery 7!",
):
    csrf_token = _initialize_csrf(client)
    return client.post(
        "/api/v1/auth/login",
        headers=_csrf_headers(csrf_token),
        json={"username": username, "password": password},
    )


def test_registration_normalizes_username_and_stores_only_argon2id_hash(auth_client):
    client, engine = auth_client

    response = _register(client, "  Analyst01 ")

    assert response.status_code == 201
    assert response.json()["username"] == "analyst01"
    with Session(engine) as db:
        user = db.scalar(select(User).where(User.username == "analyst01"))
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert user.password_hash != "Correct Horse Battery 7!"
        assert "Correct Horse Battery 7!" not in user.password_hash


def test_duplicate_username_is_rejected_case_insensitively(auth_client):
    client, _engine = auth_client
    assert _register(client, "Analyst01").status_code == 201

    response = _register(client, "analyst01")

    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "username_unavailable"


def test_password_requirements_and_username_validation(auth_client):
    client, _engine = auth_client
    csrf_token = _initialize_csrf(client)

    short_password = client.post(
        "/api/v1/auth/register",
        headers=_csrf_headers(csrf_token),
        json={"username": "analyst01", "password": "short"},
    )
    unicode_username = client.post(
        "/api/v1/auth/register",
        headers=_csrf_headers(csrf_token),
        json={"username": "analystΩ", "password": "Correct Horse Battery 7!"},
    )

    assert short_password.status_code == 422
    assert unicode_username.status_code == 422
    assert "short" not in short_password.text
    assert "Correct Horse Battery" not in unicode_username.text


def test_login_rehashes_outdated_argon2id_parameters(auth_client):
    client, engine = auth_client
    assert _register(client).status_code == 201
    old_hasher = PasswordHasher(
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
        type=Type.ID,
    )
    old_hash = old_hasher.hash("Correct Horse Battery 7!")
    with Session(engine) as db:
        user = db.scalar(select(User))
        assert user is not None
        user.password_hash = old_hash
        db.commit()

    response = _login(client)

    assert response.status_code == 200
    with Session(engine) as db:
        user = db.scalar(select(User))
        assert user is not None
        assert user.password_hash != old_hash
        assert user.password_hash.startswith("$argon2id$")


def test_invalid_credentials_use_generic_error(auth_client):
    client, _engine = auth_client
    assert _register(client).status_code == 201

    response = _login(client, password="Wrong Password 123!")

    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_credentials"
    assert response.json()["detail"]["message"] == "Invalid username or password."
    assert SESSION_COOKIE_NAME not in response.headers.get("set-cookie", "")


def test_login_creates_secure_cookie_and_stores_only_token_digest(auth_client):
    client, engine = auth_client
    _register(client)

    response = _login(client)
    cookie_header = response.headers["set-cookie"]
    raw_token = client.cookies.get(SESSION_COOKIE_NAME)

    assert response.status_code == 200
    assert raw_token
    assert f"{SESSION_COOKIE_NAME}={raw_token}" in cookie_header
    assert "HttpOnly" in cookie_header
    assert "Secure" in cookie_header
    assert "SameSite=lax" in cookie_header
    assert "Path=/" in cookie_header
    assert "Domain=" not in cookie_header
    assert "Max-Age=28800" in cookie_header
    assert response.headers["cache-control"] == "no-store"
    with Session(engine) as db:
        session = db.scalar(select(AuthSession))
        assert session is not None
        assert session.token_hash != raw_token
        assert len(session.token_hash) == 64
        assert raw_token not in session.token_hash

    current = client.get("/api/v1/auth/me")
    assert current.status_code == 200
    assert current.json()["username"] == "analyst01"


def test_login_rotates_existing_session(auth_client):
    client, engine = auth_client
    _register(client)
    assert _login(client).status_code == 200
    original_token = client.cookies.get(SESSION_COOKIE_NAME)

    response = _login(client)
    rotated_token = client.cookies.get(SESSION_COOKIE_NAME)

    assert response.status_code == 200
    assert original_token != rotated_token
    assert (
        client.get(
            "/api/v1/auth/me",
            headers={"Cookie": f"{SESSION_COOKIE_NAME}={original_token}"},
        ).status_code
        == 401
    )
    with Session(engine) as db:
        sessions = list(db.scalars(select(AuthSession).order_by(AuthSession.created_at)))
        assert len(sessions) == 2
        assert sessions[0].revoked_at is not None
        assert sessions[1].revoked_at is None


def test_expired_session_is_rejected(auth_client):
    client, engine = auth_client
    _register(client)
    assert _login(client).status_code == 200

    with Session(engine) as db:
        session = db.scalar(select(AuthSession))
        assert session is not None
        now = datetime.now(timezone.utc)
        session.created_at = now - timedelta(days=1)
        session.expires_at = now - timedelta(seconds=1)
        db.commit()

    response = client.get("/api/v1/auth/me")

    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "authentication_required"


def test_logout_revokes_session_and_clears_cookie(auth_client):
    client, engine = auth_client
    _register(client)
    assert _login(client).status_code == 200
    token = client.cookies.get(SESSION_COOKIE_NAME)
    csrf_token = _initialize_csrf(client)

    response = client.post(
        "/api/v1/auth/logout",
        headers=_csrf_headers(csrf_token),
    )

    assert response.status_code == 204
    assert "Max-Age=0" in response.headers["set-cookie"]
    with Session(engine) as db:
        session = db.get(AuthSession, hashlib.sha256(token.encode()).hexdigest())
        assert session is not None
        assert session.revoked_at is not None

    unauthorized = client.get(
        "/api/v1/auth/me",
        headers={"Cookie": f"{SESSION_COOKIE_NAME}={token}"},
    )
    assert unauthorized.status_code == 401


def test_disabled_user_cannot_login_or_use_active_session(auth_client):
    client, engine = auth_client
    assert _register(client).status_code == 201
    assert _login(client).status_code == 200
    with Session(engine) as db:
        user = db.scalar(select(User))
        assert user is not None
        user.disabled = True
        db.commit()

    current_response = client.get("/api/v1/auth/me")
    login_response = _login(client)

    assert current_response.status_code == 401
    assert login_response.status_code == 401
    assert login_response.json()["detail"]["message"] == "Invalid username or password."


def test_unauthorized_requests_are_rejected(auth_client):
    client, _engine = auth_client

    response = client.get("/api/v1/auth/me")

    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "authentication_required"


def test_cookie_mutations_require_csrf_token(auth_client):
    client, engine = auth_client

    response = client.post(
        "/api/v1/auth/register",
        json={"username": "analyst01", "password": "Correct Horse Battery 7!"},
    )

    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "csrf_failed"
    with Session(engine) as db:
        assert db.scalar(select(User)) is None


def test_csrf_cookie_is_secure_and_host_only(auth_client):
    client, _engine = auth_client
    response = client.get("/api/v1/auth/csrf")
    cookie_header = response.headers["set-cookie"]

    assert _CSRF_COOKIE_NAME in cookie_header
    assert "Secure" in cookie_header
    assert "SameSite=lax" in cookie_header
    assert "Path=/" in cookie_header
    assert "Domain=" not in cookie_header


def test_cookie_mutations_reject_untrusted_origins(auth_client):
    client, engine = auth_client
    csrf_token = _initialize_csrf(client)

    response = client.post(
        "/api/v1/auth/register",
        headers={
            _CSRF_HEADER_NAME: csrf_token,
            "Origin": "https://attacker.example",
        },
        json={"username": "analyst01", "password": "Correct Horse Battery 7!"},
    )

    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "origin_not_allowed"
    with Session(engine) as db:
        assert db.scalar(select(User)) is None


def test_registration_and_login_rate_limits_are_bounded(auth_client):
    _client, _engine = auth_client
    rate_limiter.reset()
    keys = [
        (
            rate_limiter.fingerprint("test", "global"),
            1,
            60.0,
        ),
        (
            rate_limiter.fingerprint("test", "user", "client"),
            1,
            60.0,
        ),
    ]

    assert rate_limiter.consume(keys) is None
    assert rate_limiter.consume(keys) is not None
    rate_limiter.reset()


def test_registration_rate_limit_returns_retry_after(auth_client):
    client, _engine = auth_client
    for index in range(8):
        response = _register(client, f"analyst{index:02d}")
        assert response.status_code == 201

    limited = _register(client, "analyst99")

    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) > 0
    assert limited.json()["detail"]["code"] == "rate_limited"


def test_login_rate_limit_is_per_username_and_source(auth_client):
    client, _engine = auth_client
    assert _register(client).status_code == 201
    csrf_token = _initialize_csrf(client)
    headers = _csrf_headers(csrf_token)

    for _ in range(10):
        response = client.post(
            "/api/v1/auth/login",
            headers=headers,
            json={"username": "analyst01", "password": "Wrong Password 123!"},
        )
        assert response.status_code == 401

    limited = client.post(
        "/api/v1/auth/login",
        headers=headers,
        json={"username": "analyst01", "password": "Wrong Password 123!"},
    )

    assert limited.status_code == 429
    assert limited.json()["detail"]["code"] == "rate_limited"


def test_database_failures_return_generic_error_without_details(auth_client, caplog):
    client, _engine = auth_client

    def failing_db():
        raise OperationalError(
            "select :secret",
            {"secret": "never-echo-this"},
            RuntimeError("internal-database-detail"),
        )
        yield

    app.dependency_overrides[get_db] = failing_db
    try:
        response = client.get("/api/v1/auth/me")
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "database_unavailable"
    assert "never-echo-this" not in response.text
    assert "internal-database-detail" not in response.text
    assert "never-echo-this" not in caplog.text
    assert "internal-database-detail" not in caplog.text
