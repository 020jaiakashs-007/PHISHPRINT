from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from sqlite3 import Connection as SQLiteConnection

from app.api.v1.routes.auth import SESSION_COOKIE_NAME, rate_limiter
from app.db import get_db
from app.main import app
from app.models.analysis import (
    AnalysisEngineCheck,
    AnalysisFinding,
    AnalysisRecord,
)

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_PASSWORD = "Correct Horse Battery 7!"
_CSRF_COOKIE_NAME = "__Host-phishprint_csrf"
_CSRF_HEADER_NAME = "x-csrftoken"


@pytest.fixture
def history_client(tmp_path):
    database_path = tmp_path / "analysis-history.sqlite3"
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


def _csrf_headers(client: TestClient) -> dict[str, str]:
    client.get("/api/v1/auth/csrf")
    token = client.cookies.get(_CSRF_COOKIE_NAME)
    assert token
    return {
        _CSRF_HEADER_NAME: token,
        "Origin": "http://127.0.0.1:5173",
    }


def _register_and_login(client: TestClient, username: str) -> str:
    headers = _csrf_headers(client)
    registration = client.post(
        "/api/v1/auth/register",
        headers=headers,
        json={"username": username, "password": _PASSWORD},
    )
    assert registration.status_code == 201
    user_id = registration.json()["id"]

    response = client.post(
        "/api/v1/auth/login",
        headers=_csrf_headers(client),
        json={"username": username, "password": _PASSWORD},
    )
    assert response.status_code == 200
    assert client.cookies.get(SESSION_COOKIE_NAME)
    return user_id


def _seed_analysis(
    engine,
    *,
    owner_id: str,
    analysis_id: UUID,
    created_at: datetime,
    risk_classification: str = "MEDIUM RISK",
    analysis_status: str = "completed",
    submitted_url: str = "https://example.com/login",
    evidence: list[str] | None = None,
) -> None:
    with Session(engine) as db:
        record = AnalysisRecord(
            analysis_id=analysis_id,
            user_id=UUID(owner_id),
            submitted_url=submitted_url,
            normalized_url=submitted_url,
            risk_score=45.0,
            risk_classification=risk_classification,
            verdict=(
                "INCONCLUSIVE"
                if analysis_status == "inconclusive"
                else risk_classification
            ),
            confidence_score=75.0,
            confidence_level="MEDIUM",
            confidence_components={
                "check_record_coverage": 0.8,
                "analysis_coverage": 0.8,
                "engine_availability": 0.8,
                "evidence_quality": 0.8,
                "finding_reliability": 0.8,
            },
            analysis_status=analysis_status,
            analyzed_at=created_at,
            created_at=created_at,
            reasons=["password is hunter2"],
            recommended_actions=["token abc123"],
            limitations=["authorization: Bearer auth-secret"],
        )
        db.add(record)
        db.add(
            AnalysisEngineCheck(
                analysis_id=analysis_id,
                engine="domain_intelligence",
                status="completed_with_findings",
                finding_count=1,
                error_type="credential engine-secret",
            )
        )
        db.add(
            AnalysisFinding(
                analysis_id=analysis_id,
                position=0,
                rule_id="test.history_finding",
                category="test",
                severity="medium",
                confidence=0.85,
                title="History test finding",
                description="Stored finding description.",
                evidence=evidence or ["safe finding evidence"],
                recommended_action="Review the destination.",
                source_engines=["domain_intelligence"],
                severity_weight=30.0,
                evidence_quality=0.8,
                score_contribution=24.0,
                duplicate_count=1,
                aggregation_notes=[],
            )
        )
        db.commit()


def _count_rows(engine, model) -> int:
    with Session(engine) as db:
        return db.scalar(select(func.count()).select_from(model)) or 0


def test_history_requires_auth_returns_empty_and_csrf_protects_delete(
    history_client,
):
    client, engine = history_client
    analysis_id = UUID("00000000-0000-0000-0000-000000000001")

    assert client.get("/api/v1/analyses").status_code == 401
    assert client.get(f"/api/v1/analyses/{analysis_id}").status_code == 401
    assert client.delete(f"/api/v1/analyses/{analysis_id}").status_code == 401

    owner_id = _register_and_login(client, "analyst01")
    empty = client.get("/api/v1/analyses")
    assert empty.status_code == 200
    assert empty.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}
    assert empty.headers["cache-control"] == "no-store"

    _seed_analysis(
        engine,
        owner_id=owner_id,
        analysis_id=analysis_id,
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    csrf_headers = _csrf_headers(client)
    missing_csrf = client.delete(
        f"/api/v1/analyses/{analysis_id}",
        headers={"Origin": csrf_headers["Origin"]},
    )
    assert missing_csrf.status_code == 403

    untrusted_origin = client.delete(
        f"/api/v1/analyses/{analysis_id}",
        headers={**csrf_headers, "Origin": "https://evil.example"},
    )
    assert untrusted_origin.status_code == 403
    assert _count_rows(engine, AnalysisRecord) == 1

    deleted = client.delete(
        f"/api/v1/analyses/{analysis_id}",
        headers=csrf_headers,
    )
    assert deleted.status_code == 204
    assert deleted.headers["cache-control"] == "no-store"
    assert _count_rows(engine, AnalysisRecord) == 0
    assert _count_rows(engine, AnalysisEngineCheck) == 0
    assert _count_rows(engine, AnalysisFinding) == 0

    repeated = client.delete(
        f"/api/v1/analyses/{analysis_id}",
        headers=_csrf_headers(client),
    )
    assert repeated.status_code == 404
    assert repeated.json()["detail"]["code"] == "analysis_not_found"


def test_history_list_is_owner_scoped_paginated_and_stably_ordered(
    history_client,
):
    client, engine = history_client
    owner_a = _register_and_login(client, "analyst01")
    other_client = TestClient(app, base_url="https://testserver")
    try:
        owner_b = _register_and_login(other_client, "analyst02")
        same_time = datetime(2026, 2, 1, tzinfo=timezone.utc)
        ids = [
            UUID("00000000-0000-0000-0000-000000000001"),
            UUID("00000000-0000-0000-0000-000000000002"),
            UUID("00000000-0000-0000-0000-000000000003"),
        ]
        _seed_analysis(
            engine,
            owner_id=owner_a,
            analysis_id=ids[0],
            created_at=same_time,
            risk_classification="LOW RISK",
        )
        _seed_analysis(
            engine,
            owner_id=owner_a,
            analysis_id=ids[1],
            created_at=same_time,
            risk_classification="HIGH RISK",
            analysis_status="inconclusive",
        )
        _seed_analysis(
            engine,
            owner_id=owner_a,
            analysis_id=ids[2],
            created_at=same_time,
            risk_classification="MEDIUM RISK",
        )
        other_id = UUID("00000000-0000-0000-0000-000000000004")
        _seed_analysis(
            engine,
            owner_id=owner_b,
            analysis_id=other_id,
            created_at=same_time,
            risk_classification="HIGH RISK",
        )

        page_one = client.get("/api/v1/analyses", params={"limit": 2})
        page_two = client.get(
            "/api/v1/analyses",
            params={"limit": 2, "offset": 2},
        )
        assert page_one.status_code == 200
        assert page_one.json()["total"] == 3
        assert [item["analysis_id"] for item in page_one.json()["items"]] == [
            str(ids[2]),
            str(ids[1]),
        ]
        assert [item["analysis_id"] for item in page_two.json()["items"]] == [
            str(ids[0])
        ]
        assert page_two.json()["total"] == 3

        filtered = client.get(
            "/api/v1/analyses",
            params={
                "risk_classification": "HIGH RISK",
                "analysis_status": "inconclusive",
            },
        )
        assert filtered.status_code == 200
        assert filtered.json()["total"] == 1
        assert filtered.json()["items"][0]["analysis_id"] == str(ids[1])

        for params in (
            {"limit": 0},
            {"limit": 101},
            {"offset": -1},
            {"offset": 1_000_001},
            {"risk_classification": "UNKNOWN"},
            {"analysis_status": "failed"},
        ):
            assert client.get("/api/v1/analyses", params=params).status_code == 422

        other_list = other_client.get("/api/v1/analyses")
        assert other_list.status_code == 200
        assert [item["analysis_id"] for item in other_list.json()["items"]] == [
            str(other_id)
        ]
    finally:
        other_client.close()


def test_history_detail_is_complete_sanitized_and_hides_other_users(
    history_client,
):
    client, engine = history_client
    owner_a = _register_and_login(client, "analyst01")
    other_client = TestClient(app, base_url="https://testserver")
    try:
        owner_b = _register_and_login(other_client, "analyst02")
        analysis_id = UUID("00000000-0000-0000-0000-000000000011")
        other_id = UUID("00000000-0000-0000-0000-000000000012")
        _seed_analysis(
            engine,
            owner_id=owner_a,
            analysis_id=analysis_id,
            created_at=datetime(2026, 3, 1, tzinfo=timezone.utc),
            submitted_url=(
                "https://alice:password123@example.com/login"
                "?token=private-token#private-fragment"
            ),
            evidence=[
                "Hostname: api-key-hunter2.example.com",
                "password is evidence-secret",
            ],
        )
        _seed_analysis(
            engine,
            owner_id=owner_b,
            analysis_id=other_id,
            created_at=datetime(2026, 3, 2, tzinfo=timezone.utc),
        )

        detail = client.get(f"/api/v1/analyses/{analysis_id}")
        assert detail.status_code == 200
        assert detail.headers["cache-control"] == "no-store"
        data = detail.json()
        assert data["analysis_id"] == str(analysis_id)
        assert data["risk_score"] == 45.0
        assert data["risk_classification"] == "MEDIUM RISK"
        assert data["confidence_components"]["evidence_quality"] == 0.8
        assert data["analysis_status"] == "completed"
        assert len(data["engine_checks"]) == 1
        assert len(data["findings"]) == 1
        assert data["findings"][0]["severity"] == "medium"
        assert "[REDACTED].example.com" in data["findings"][0]["evidence"][0]

        for secret in (
            "alice",
            "password123",
            "private-token",
            "private-fragment",
            "hunter2",
            "evidence-secret",
            "engine-secret",
            "auth-secret",
        ):
            assert secret not in detail.text

        other_owner_detail = other_client.get(
            f"/api/v1/analyses/{analysis_id}"
        )
        nonexistent_detail = other_client.get(
            "/api/v1/analyses/00000000-0000-0000-0000-000000000099"
        )
        assert other_owner_detail.status_code == nonexistent_detail.status_code == 404
        assert other_owner_detail.json() == nonexistent_detail.json()
        assert other_owner_detail.json()["detail"]["code"] == "analysis_not_found"

        denied_delete = other_client.delete(
            f"/api/v1/analyses/{analysis_id}",
            headers=_csrf_headers(other_client),
        )
        nonexistent_delete = other_client.delete(
            "/api/v1/analyses/00000000-0000-0000-0000-000000000099",
            headers=_csrf_headers(other_client),
        )
        assert denied_delete.status_code == nonexistent_delete.status_code == 404
        assert denied_delete.json() == other_owner_detail.json()
        assert denied_delete.json() == nonexistent_delete.json()
        assert _count_rows(engine, AnalysisRecord) == 2
    finally:
        other_client.close()


def test_history_delete_database_failure_rolls_back_everything(
    history_client,
):
    client, engine = history_client
    owner_id = _register_and_login(client, "analyst01")
    analysis_id = UUID("00000000-0000-0000-0000-000000000021")
    _seed_analysis(
        engine,
        owner_id=owner_id,
        analysis_id=analysis_id,
        created_at=datetime(2026, 4, 1, tzinfo=timezone.utc),
    )

    def fail_analysis_delete(
        _connection,
        _cursor,
        statement,
        parameters,
        _context,
        _executemany,
    ):
        if statement.lstrip().upper().startswith("DELETE FROM ANALYSIS_RECORDS"):
            raise OperationalError(
                statement,
                parameters,
                sqlite3.OperationalError("synthetic database failure"),
            )

    event.listen(engine, "before_cursor_execute", fail_analysis_delete)
    try:
        response = client.delete(
            f"/api/v1/analyses/{analysis_id}",
            headers=_csrf_headers(client),
        )
    finally:
        event.remove(engine, "before_cursor_execute", fail_analysis_delete)

    assert response.status_code == 503
    assert "synthetic database failure" not in response.text
    assert _count_rows(engine, AnalysisRecord) == 1
    assert _count_rows(engine, AnalysisEngineCheck) == 1
    assert _count_rows(engine, AnalysisFinding) == 1
