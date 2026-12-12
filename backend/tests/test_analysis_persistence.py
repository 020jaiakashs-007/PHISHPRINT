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
from sqlalchemy.orm import Session, selectinload
from sqlite3 import Connection as SQLiteConnection

from app.api.v1.routes.analysis import get_orchestrator
from app.api.v1.routes.auth import SESSION_COOKIE_NAME, rate_limiter
from app.api.v1.schemas.analysis import AnalysisResponse
from app.db import get_db
from app.main import app
from app.models.analysis import (
    AnalysisEngineCheck,
    AnalysisFinding,
    AnalysisRecord,
)
from app.models.auth import AuthSession, User
from app.services.analysis_persistence import persist_analysis
from phishprint_engine.application.orchestration import URLAnalysisOrchestrator
from phishprint_engine.application.risk_scoring import RiskScorer
from phishprint_engine.domain.models import Finding

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_ANALYSIS_ID = UUID("12345678-1234-5678-1234-567812345678")
_ANALYZED_AT = datetime(2026, 1, 1, tzinfo=timezone.utc)
_PASSWORD = "Correct Horse Battery 7!"
_CSRF_COOKIE_NAME = "__Host-phishprint_csrf"
_CSRF_HEADER_NAME = "x-csrftoken"


@pytest.fixture
def persistence_client(tmp_path):
    database_path = tmp_path / "analysis-persistence.sqlite3"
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

    def fixed_orchestrator():
        return _orchestrator_with_finding()

    app.dependency_overrides.clear()
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_orchestrator] = fixed_orchestrator
    rate_limiter.reset()
    with TestClient(app, base_url="https://testserver") as client:
        yield client, engine
    app.dependency_overrides.clear()
    engine.dispose()


def _orchestrator_with_finding(
    *,
    evidence: list[str] | None = None,
    recommended_action: str = "Review the destination before interacting.",
) -> URLAnalysisOrchestrator:
    finding = Finding(
        rule_id="test.persistence_indicator",
        category="test",
        severity="medium",
        confidence=0.85,
        title="Persistence test indicator",
        description="A synthetic finding used to verify persisted evidence.",
        evidence=evidence or ["safe test evidence"],
        recommended_action=recommended_action,
    )
    return URLAnalysisOrchestrator(
        domain_engine=lambda _parsed: [finding],
        obfuscation_engine=lambda _parsed: [],
        clock=lambda: _ANALYZED_AT,
        analysis_id_factory=lambda: _ANALYSIS_ID,
    )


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


def _register(client: TestClient, username: str) -> str:
    csrf_token = _initialize_csrf(client)
    response = client.post(
        "/api/v1/auth/register",
        headers=_csrf_headers(csrf_token),
        json={"username": username, "password": _PASSWORD},
    )
    assert response.status_code == 201
    return response.json()["id"]


def _login(client: TestClient, username: str) -> None:
    csrf_token = _initialize_csrf(client)
    response = client.post(
        "/api/v1/auth/login",
        headers=_csrf_headers(csrf_token),
        json={"username": username, "password": _PASSWORD},
    )
    assert response.status_code == 200
    assert SESSION_COOKIE_NAME in client.cookies


def _analysis_headers(client: TestClient) -> dict[str, str]:
    return _csrf_headers(_initialize_csrf(client))


def _raw_analysis_response(url: str) -> AnalysisResponse:
    finding = Finding(
        rule_id="test.raw_evidence",
        category="test",
        severity="medium",
        confidence=0.85,
        title="Raw evidence fixture",
        description="Raw evidence must be sanitized by persistence.",
        evidence=[
            "api_key=persisted-api-key",
            "Contact private.user@example.test",
            "https://nested-user:nested-password@example.test/"
            "?token=nested-token#nested-fragment",
        ],
        recommended_action="Use access_token=recommendation-secret carefully.",
    )
    analysis = URLAnalysisOrchestrator(
        domain_engine=lambda _parsed: [finding],
        obfuscation_engine=lambda _parsed: [],
        clock=lambda: _ANALYZED_AT,
        analysis_id_factory=lambda: _ANALYSIS_ID,
    ).analyze(url)
    assessment = RiskScorer().score(analysis)
    assert assessment.risk_score is not None
    assert assessment.risk_classification is not None
    return AnalysisResponse(
        analysis_id=analysis.analysis_id,
        submitted_url=analysis.submitted_url,
        normalized_url=analysis.normalized_url,
        input_status="valid",
        analysis_status=(
            "inconclusive"
            if assessment.verdict == "INCONCLUSIVE"
            else "completed"
        ),
        engine_results=analysis.checks,
        findings=assessment.scored_findings,
        risk_score=assessment.risk_score,
        risk_classification=assessment.risk_classification,
        verdict=assessment.verdict,
        confidence=assessment.confidence,
        analyzed_at=analysis.analyzed_at,
        reasons=assessment.reasons,
        recommended_actions=assessment.recommended_actions,
        limitations=["A synthetic persistence test."],
    )


def _register_and_login(client: TestClient, username: str = "analyst01") -> str:
    user_id = _register(client, username)
    _login(client, username)
    return user_id


def test_authenticated_analysis_persists_sanitized_result_and_owner(
    persistence_client,
):
    client, engine = persistence_client
    owner_id = _register_and_login(client)
    raw_session_token = client.cookies.get(SESSION_COOKIE_NAME)
    submitted = (
        "https://alice:credential-password@example.com/"
        "reset-password/reset-token-value"
        "?api_key=query-api-key#private-fragment"
    )
    app.dependency_overrides[get_orchestrator] = lambda: _orchestrator_with_finding(
        evidence=[
            "access_token=evidence-token",
            "Contact private.user@example.test",
        ],
        recommended_action="Use access_token=recommendation-secret carefully.",
    )

    response = client.post(
        "/api/v1/analyze",
        headers=_analysis_headers(client),
        json={"url": submitted},
    )

    assert response.status_code == 200
    analysis_id = UUID(response.json()["analysis_id"])
    with Session(engine) as db:
        record = db.scalar(
            select(AnalysisRecord)
            .options(
                selectinload(AnalysisRecord.engine_checks),
                selectinload(AnalysisRecord.findings),
            )
            .where(AnalysisRecord.analysis_id == analysis_id)
        )
        assert record is not None
        assert str(record.user_id) == owner_id
        assert record.submitted_url == (
            "https://example.com/reset-password/%5BREDACTED%5D"
            "?api_key=%5BREDACTED%5D#%5BREDACTED%5D"
        )
        assert record.normalized_url is not None
        assert len(record.engine_checks) == 2
        assert len(record.findings) == 1
        assert set(record.findings[0].evidence) == {
            "access_token=[REDACTED]",
            "Contact [REDACTED]",
        }
        assert record.findings[0].recommended_action == (
            "Use access_token=[REDACTED] carefully."
        )
        persisted_text = repr(
            {
                "submitted_url": record.submitted_url,
                "normalized_url": record.normalized_url,
                "confidence_components": record.confidence_components,
                "reasons": record.reasons,
                "recommended_actions": record.recommended_actions,
                "limitations": record.limitations,
                "engine_checks": [
                    (
                        check.engine,
                        check.status,
                        check.unavailable_reason,
                        check.error_type,
                    )
                    for check in record.engine_checks
                ],
                "findings": [
                    (
                        finding.rule_id,
                        finding.category,
                        finding.title,
                        finding.description,
                        finding.evidence,
                        finding.recommended_action,
                        finding.source_engines,
                        finding.aggregation_notes,
                    )
                    for finding in record.findings
                ],
            }
        )
        for secret in (
            "alice",
            "credential-password",
            "reset-token-value",
            "query-api-key",
            "private-fragment",
            "evidence-token",
            "private.user@example.test",
            "nested-token",
            "nested-user",
            "nested-password",
            "nested-fragment",
            "recommendation-secret",
            raw_session_token,
        ):
            assert secret not in persisted_text

        stored_session = db.scalar(select(AuthSession))
        assert stored_session is not None
        assert stored_session.token_hash != raw_session_token
        assert raw_session_token not in stored_session.token_hash
        user = db.get(User, UUID(owner_id))
        assert user is not None
        assert _PASSWORD not in user.password_hash


def test_anonymous_analysis_still_succeeds_without_persistence(
    persistence_client,
):
    client, engine = persistence_client

    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/"},
    )

    assert response.status_code == 200
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(AnalysisRecord)) == 0


def test_persistence_service_sanitizes_raw_response_before_writing(
    persistence_client,
):
    client, engine = persistence_client
    owner_id = _register_and_login(client)
    opaque_hostname_label = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    response = _raw_analysis_response(
        f"https://{opaque_hostname_label}.example.com/"
        "password/private-path-secret"
        "?auth_token=private-query-secret#private-fragment"
    )
    response.reasons.append("password is hunter2")
    response.recommended_actions.append("token abc123")
    response.engine_results[0] = response.engine_results[0].model_copy(
        update={"error_type": "API key is key7"}
    )
    original_finding = response.findings[0]
    response.findings[0] = original_finding.model_copy(
        update={
            "description": "credential hunter2",
            "evidence": original_finding.evidence
            + [
                "password is evidence-pass",
                "password\u200b=x",
                "Hostname: api-key-hunter2.example.com",
            ],
            "recommended_action": "secret is action-pass",
        }
    )
    with Session(engine) as db:
        owner = db.get(User, UUID(owner_id))
        assert owner is not None
        persist_analysis(db, owner, response)

    with Session(engine) as db:
        record = db.scalar(
            select(AnalysisRecord)
            .options(
                selectinload(AnalysisRecord.engine_checks),
                selectinload(AnalysisRecord.findings),
            )
            .where(AnalysisRecord.analysis_id == _ANALYSIS_ID)
        )
        assert record is not None
        rendered = repr(record)
        rendered += repr(record.findings[0].evidence)
        rendered += record.findings[0].recommended_action
        rendered += repr(record.reasons)
        rendered += repr(record.recommended_actions)
        rendered += repr(record.engine_checks[0].error_type)
        rendered += record.findings[0].description
        for secret in (
            opaque_hostname_label,
            "hunter2",
            "abc123",
            "key7",
            "evidence-pass",
            "action-pass",
            "api-key-hunter2.example.com",
            "raw-user",
            "raw-password",
            "private-path-secret",
            "private-query-secret",
            "private-fragment",
            "persisted-api-key",
            "private.user@example.test",
            "nested-user",
            "nested-password",
            "nested-token",
            "nested-fragment",
            "recommendation-secret",
        ):
            assert secret not in rendered
        assert record.submitted_url == (
            "https://[REDACTED].example.com/password/"
            "%5BREDACTED%5D?auth_token=%5BREDACTED%5D"
            "#%5BREDACTED%5D"
        )
        assert "password is [REDACTED]" in record.reasons
        assert "token [REDACTED]" in record.recommended_actions
        assert record.engine_checks[0].error_type == (
            "API key is [REDACTED]"
        )
        assert record.findings[0].description == (
            "credential [REDACTED]"
        )
        assert "password=[REDACTED]" in record.findings[0].evidence
        assert any(
            "[REDACTED].example.com" in evidence
            for evidence in record.findings[0].evidence
        )


def test_analysis_id_retry_is_idempotent_and_cannot_change_owner(
    persistence_client,
):
    client, engine = persistence_client
    owner_one_id = _register_and_login(client, "analyst01")
    first = client.post(
        "/api/v1/analyze",
        headers=_analysis_headers(client),
        json={"url": "https://first.example/login"},
    )
    assert first.status_code == 200

    retry = client.post(
        "/api/v1/analyze",
        headers=_analysis_headers(client),
        json={"url": "https://first.example/login"},
    )
    assert retry.status_code == 200
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(AnalysisRecord)) == 1

    _register(client, "analyst02")
    _login(client, "analyst02")
    conflict = client.post(
        "/api/v1/analyze",
        headers=_analysis_headers(client),
        json={"url": "https://second.example/private"},
    )
    assert conflict.status_code == 409
    assert "first.example" not in conflict.text
    with Session(engine) as db:
        record = db.scalar(select(AnalysisRecord))
        assert record is not None
        assert str(record.user_id) == owner_one_id
        assert record.submitted_url == "https://first.example/login"
        assert db.scalar(select(func.count()).select_from(AnalysisRecord)) == 1


def test_database_failure_rolls_back_all_analysis_rows_and_is_generic(
    persistence_client,
    caplog,
):
    client, engine = persistence_client
    _register_and_login(client)
    failure_secret = "database-private-secret"
    app.dependency_overrides[get_orchestrator] = lambda: _orchestrator_with_finding(
        evidence=[f"api_key={failure_secret}"]
    )

    def fail_finding_insert(
        _connection,
        _cursor,
        statement,
        parameters,
        _context,
        _executemany,
    ):
        if statement.lstrip().upper().startswith("INSERT INTO ANALYSIS_FINDINGS"):
            raise OperationalError(
                statement,
                parameters,
                sqlite3.OperationalError(failure_secret),
            )

    event.listen(engine, "before_cursor_execute", fail_finding_insert)
    try:
        response = client.post(
            "/api/v1/analyze",
            headers=_analysis_headers(client),
            json={"url": "https://example.com/private"},
        )
    finally:
        event.remove(engine, "before_cursor_execute", fail_finding_insert)

    assert response.status_code == 503
    assert failure_secret not in response.text
    assert failure_secret not in caplog.text
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(AnalysisRecord)) == 0
        assert db.scalar(select(func.count()).select_from(AnalysisEngineCheck)) == 0
        assert db.scalar(select(func.count()).select_from(AnalysisFinding)) == 0


def test_authentication_and_analysis_response_contract_remain_compatible(
    persistence_client,
):
    client, _engine = persistence_client
    _register_and_login(client)
    assert client.get("/api/v1/auth/me").status_code == 200

    response = client.post(
        "/api/v1/analyze",
        headers=_analysis_headers(client),
        json={"url": "https://example.com/login"},
    )

    assert response.status_code == 200
    assert set(response.json()) == set(AnalysisResponse.model_fields)
