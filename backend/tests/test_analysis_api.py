from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from app.api.v1.routes.analysis import get_orchestrator
from app.api.v1.schemas.analysis import AnalysisResponse, ErrorResponse
from app.main import app
from phishprint_engine.application.orchestration import URLAnalysisOrchestrator
from phishprint_engine.domain.models import (
    AnalysisResult,
    EngineCheck,
    Finding,
)

_ANALYSIS_ID = UUID("12345678-1234-5678-1234-567812345678")
_ANALYZED_AT = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def client():
    app.dependency_overrides.clear()
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _fixed_orchestrator(**kwargs) -> URLAnalysisOrchestrator:
    return URLAnalysisOrchestrator(
        clock=lambda: _ANALYZED_AT,
        analysis_id_factory=lambda: _ANALYSIS_ID,
        **kwargs,
    )


def test_valid_url_returns_typed_analysis_and_risk_response(client):
    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://Example.com/login"},
    )

    assert response.status_code == 200
    result = AnalysisResponse.model_validate(response.json())
    assert result.analysis_id is not None
    assert result.submitted_url == "https://example.com/login"
    assert result.normalized_url == "https://example.com/login"
    assert result.analysis_status == "completed"
    assert result.input_status == "valid"
    assert result.risk_score == 0
    assert result.risk_classification == "LOW RISK"
    assert result.verdict == "LOW RISK"
    assert result.confidence.level == "HIGH"
    assert {check.engine for check in result.engine_results} == {
        "domain_intelligence",
        "url_obfuscation",
    }


def test_openapi_documents_versioned_analysis_request_and_response(client):
    response = client.get("/openapi.json")

    assert response.status_code == 200
    operation = response.json()["paths"]["/api/v1/analyze"]["post"]
    assert operation["requestBody"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("/URLAnalysisRequest")
    assert operation["responses"]["200"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("/AnalysisResponse")
    assert operation["responses"]["422"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("/ErrorResponse")


@pytest.mark.parametrize(
    ("url", "expected_error"),
    [
        ("ftp://example.com", "unsupported_scheme"),
        ("https://example.com:invalid", "invalid_port"),
    ],
)
def test_invalid_or_unsupported_urls_are_rejected_without_echoing_input(
    client,
    url,
    expected_error,
):
    response = client.post("/api/v1/analyze", json={"url": url})

    assert response.status_code == 422
    error = ErrorResponse.model_validate(response.json())
    assert error.detail.code == "invalid_url"
    assert expected_error in error.detail.errors


def test_request_validation_rejects_blank_and_oversized_values_safely(client):
    secret_marker = "must-not-be-reflected"
    blank_response = client.post(
        "/api/v1/analyze",
        json={"url": "   "},
    )
    secret_response = client.post(
        "/api/v1/analyze",
        json={"url": f"ftp://user:{secret_marker}@example.com"},
    )
    oversized_response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/" + ("x" * 8192)},
    )

    assert blank_response.status_code == 422
    assert secret_response.status_code == 422
    assert oversized_response.status_code == 422
    assert "must-not-be-reflected" not in secret_response.text
    assert "https://example.com/" not in oversized_response.text
    assert ErrorResponse.model_validate(blank_response.json()).detail.code == (
        "invalid_request"
    )


def test_risk_score_and_findings_are_propagated_from_existing_engines(
    client,
):
    finding = Finding(
        rule_id="test.high_indicator",
        category="test",
        severity="high",
        confidence=0.9,
        title="High indicator",
        description="A test indicator with supporting evidence.",
        evidence=["test host evidence"],
        recommended_action="Review the destination before interacting.",
    )
    app.dependency_overrides[get_orchestrator] = lambda: _fixed_orchestrator(
        domain_engine=lambda parsed_url: [finding],
        obfuscation_engine=lambda parsed_url: [],
    )

    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/"},
    )

    assert response.status_code == 200
    result = AnalysisResponse.model_validate(response.json())
    assert result.risk_score == 35
    assert result.risk_classification == "MEDIUM RISK"
    assert result.verdict == "MEDIUM RISK"
    assert len(result.findings) == 1
    assert result.findings[0].severity == "high"
    assert result.findings[0].score_contribution == 35
    assert result.findings[0].source_engines == ["domain_intelligence"]


def test_response_redacts_sensitive_url_and_nested_finding_evidence(client):
    secrets = (
        "alice",
        "credential-password",
        "reset-token-value",
        "query-api-key",
        "private-fragment",
        "user@example.test",
        "nested-secret-value",
        "nested-user",
        "nested-password",
    )
    submitted = (
        "https://alice:credential-password@example.com/"
        "reset-password/reset-token-value"
        "?api_key=query-api-key#private-fragment"
    )
    finding = Finding(
        rule_id="test.sensitive_evidence",
        category="test",
        severity="medium",
        confidence=0.8,
        title="Sensitive evidence test",
        description="A finding with synthetic sensitive evidence.",
        evidence=[
            "api_key=nested-secret-value",
            "Contact user@example.test",
            "See https://nested-user:nested-password@example.test/"
            "?token=nested-secret-value#nested-secret-value",
        ],
        recommended_action="Review the destination safely.",
    )
    app.dependency_overrides[get_orchestrator] = lambda: _fixed_orchestrator(
        domain_engine=lambda parsed_url: [finding],
        obfuscation_engine=lambda parsed_url: [],
    )

    response = client.post("/api/v1/analyze", json={"url": submitted})

    assert response.status_code == 200
    result = AnalysisResponse.model_validate(response.json())
    assert result.submitted_url.startswith("https://example.com/")
    assert result.normalized_url is not None
    assert "%5BREDACTED%5D" in result.submitted_url
    assert "[REDACTED]" in result.findings[0].evidence[0]
    for secret in secrets:
        assert secret not in response.text


def test_unexpected_analysis_error_is_generic_and_not_logged(
    client,
    caplog,
):
    secret = "private-session-token-0123456789"

    class CrashingOrchestrator:
        def analyze(self, submitted_url):
            raise RuntimeError(f"failure for {submitted_url} {secret}")

    app.dependency_overrides[get_orchestrator] = CrashingOrchestrator
    submitted = f"https://example.com/path?token={secret}"

    response = client.post("/api/v1/analyze", json={"url": submitted})

    assert response.status_code == 500
    assert secret not in response.text
    assert "example.com/path" not in response.text
    assert secret not in caplog.text
    assert submitted not in caplog.text


def test_engine_failure_is_returned_as_inconclusive_without_fabricated_findings(
    client,
):
    def failing_engine(parsed_url):
        raise RuntimeError("private engine details")

    app.dependency_overrides[get_orchestrator] = lambda: _fixed_orchestrator(
        domain_engine=failing_engine,
        obfuscation_engine=lambda parsed_url: [],
    )

    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/"},
    )

    assert response.status_code == 200
    result = AnalysisResponse.model_validate(response.json())
    domain_check = next(
        check
        for check in result.engine_results
        if check.engine == "domain_intelligence"
    )
    assert result.analysis_status == "inconclusive"
    assert result.verdict == "INCONCLUSIVE"
    assert domain_check.status == "unavailable"
    assert domain_check.error_type == "RuntimeError"
    assert result.findings == []
    assert "private engine details" not in response.text


def test_missing_engine_result_is_inconclusive(client):
    class MissingEngineOrchestrator(URLAnalysisOrchestrator):
        def analyze(self, submitted_url: str) -> AnalysisResult:
            return AnalysisResult(
                analysis_id=_ANALYSIS_ID,
                submitted_url=submitted_url,
                normalized_url=submitted_url,
                analyzed_at=_ANALYZED_AT,
                input_status="valid",
                checks=[
                    EngineCheck(
                        engine="domain_intelligence",
                        status="completed_no_findings",
                        finding_count=0,
                    )
                ],
            )

    app.dependency_overrides[get_orchestrator] = MissingEngineOrchestrator

    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/"},
    )

    assert response.status_code == 200
    result = AnalysisResponse.model_validate(response.json())
    assert result.analysis_status == "inconclusive"
    assert result.verdict == "INCONCLUSIVE"
    assert result.risk_score == 0
    assert any("url_obfuscation" in reason for reason in result.reasons)


def test_api_analysis_remains_offline(client, monkeypatch):
    def reject_network(*args, **kwargs):
        raise AssertionError("API analysis must not make network requests")

    monkeypatch.setattr("socket.getaddrinfo", reject_network)
    monkeypatch.setattr("requests.sessions.Session.request", reject_network)

    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/"},
    )

    assert response.status_code == 200
