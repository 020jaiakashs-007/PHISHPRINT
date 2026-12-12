from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

import pytest

from phishprint_engine.application.orchestration import URLAnalysisOrchestrator
from phishprint_engine.domain.models import Finding

_FIXED_ANALYSIS_ID = UUID("12345678-1234-5678-1234-567812345678")
_FIXED_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _service(**kwargs) -> URLAnalysisOrchestrator:
    return URLAnalysisOrchestrator(
        clock=lambda: _FIXED_TIME,
        analysis_id_factory=lambda: _FIXED_ANALYSIS_ID,
        **kwargs,
    )


def _finding(evidence: list[str] | None = None) -> Finding:
    return Finding(
        rule_id="shared.test_indicator",
        category="test",
        severity="medium",
        confidence=0.8,
        title="Test indicator",
        description="A test indicator for orchestration.",
        evidence=evidence or ["shared evidence"],
        recommended_action="Review the test evidence.",
    )


def test_normal_url_completes_both_engines_without_claiming_legitimacy() -> None:
    result = _service().analyze("https://Example.com/")

    assert result.input_status == "valid"
    assert result.normalized_url == "https://example.com/"
    assert result.findings == []
    assert [check.status for check in result.checks] == [
        "completed_no_findings",
        "completed_no_findings",
    ]
    assert all(check.unavailable_reason is None for check in result.checks)


def test_suspicious_url_unifies_domain_and_obfuscation_findings() -> None:
    result = _service().analyze(
        "https://раypal.example.com/login?next=%252Faccount"
    )

    source_engines = {
        engine
        for finding in result.findings
        for engine in finding.source_engines
    }
    assert source_engines == {"domain_intelligence", "url_obfuscation"}
    assert any(
        finding.rule_id == "brand.possible_impersonation.paypal"
        for finding in result.findings
    )
    assert any(
        finding.rule_id == "obfuscation.double_encoded_content"
        for finding in result.findings
    )
    assert all(
        check.status == "completed_with_findings" for check in result.checks
    )


def test_simultaneous_findings_preserve_source_and_evidence() -> None:
    result = _service().analyze(
        "https://trusted.example@evil-paypal.example.com/a/%252e%252e/login"
        "?tag=one&tag=two"
    )

    assert len(result.findings) > 1
    assert any(
        finding.source_engines == ["domain_intelligence"]
        for finding in result.findings
    )
    obfuscation_findings = [
        finding
        for finding in result.findings
        if "url_obfuscation" in finding.source_engines
    ]
    assert obfuscation_findings
    assert all(finding.evidence for finding in result.findings)
    userinfo = next(
        finding
        for finding in result.findings
        if finding.rule_id == "obfuscation.authority_userinfo"
    )
    assert "evil-paypal.example.com" in " ".join(userinfo.evidence)
    assert "trusted.example" not in " ".join(userinfo.evidence)


def test_duplicate_findings_merge_sources_and_keep_all_distinct_evidence() -> None:
    domain_finding = _finding(["domain engine evidence"])
    obfuscation_finding = _finding(["obfuscation engine evidence"])
    service = _service(
        domain_engine=lambda parsed: [domain_finding],
        obfuscation_engine=lambda parsed: [obfuscation_finding],
    )

    result = service.analyze("https://example.com/")

    assert len(result.findings) == 1
    merged = result.findings[0]
    assert merged.source_engines == ["domain_intelligence", "url_obfuscation"]
    assert merged.evidence == [
        "domain engine evidence",
        "obfuscation engine evidence",
    ]


def test_engine_failure_isolated_and_reported_as_unavailable(caplog) -> None:
    def failing_engine(parsed):
        raise RuntimeError("private engine details")

    service = _service(
        domain_engine=failing_engine,
        obfuscation_engine=lambda parsed: [_finding(["obfuscation completed"])],
    )
    result = service.analyze("https://example.com/")

    domain_check = next(
        check for check in result.checks if check.engine == "domain_intelligence"
    )
    obfuscation_check = next(
        check for check in result.checks if check.engine == "url_obfuscation"
    )
    assert domain_check.status == "unavailable"
    assert domain_check.unavailable_reason == "engine_failure"
    assert domain_check.error_type == "RuntimeError"
    assert obfuscation_check.status == "completed_with_findings"
    assert len(result.findings) == 1
    assert "private engine details" not in caplog.text


def test_invalid_url_is_reported_and_domain_check_is_unavailable() -> None:
    result = _service().analyze("")

    assert result.input_status == "invalid"
    assert result.input_errors == ["empty_url"]
    assert result.normalized_url is None
    assert result.checks[0].status == "unavailable"
    assert result.checks[0].unavailable_reason == "invalid_input"
    assert result.checks[1].status == "completed_no_findings"
    assert result.findings == []


def test_non_string_input_is_rejected_explicitly() -> None:
    with pytest.raises(TypeError, match="submitted_url must be a string"):
        _service().analyze(123)  # type: ignore[arg-type]


def test_normalized_url_omits_userinfo_and_preserves_input_evidence() -> None:
    submitted = "https://alice:secret@Example.com:8443/path?q=1#part"
    result = _service().analyze(submitted)

    assert result.submitted_url == submitted
    assert result.normalized_url == "https://example.com:8443/path?q=1#part"
    assert result.normalization_notes == ["userinfo_omitted_from_normalized_url"]
    assert "alice" not in result.normalized_url
    assert "secret" not in result.normalized_url
    assert any(
        finding.rule_id == "obfuscation.authority_userinfo"
        for finding in result.findings
    )


def test_orchestration_is_deterministic_with_stable_metadata_and_offline(
    monkeypatch,
) -> None:
    def reject_request(*args, **kwargs):
        raise AssertionError("Orchestration must not make network requests")

    monkeypatch.setattr("requests.sessions.Session.request", reject_request)
    service = _service()
    submitted = "https://раypal.example.com/login?next=%252Faccount"

    first_run = service.analyze(submitted)
    second_run = service.analyze(submitted)

    assert first_run == second_run
    assert first_run.analysis_id == _FIXED_ANALYSIS_ID
    assert first_run.analyzed_at == _FIXED_TIME
    severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3}
    finding_order = [
        (-severity_order[finding.severity], finding.rule_id)
        for finding in first_run.findings
    ]
    assert finding_order == sorted(finding_order)
    assert all(finding.source_engines for finding in first_run.findings)


def test_normalized_result_schema_is_ready_for_future_scoring() -> None:
    result = _service().analyze("https://example.com/")
    data = result.model_dump()

    assert data["input_status"] == "valid"
    assert {check["engine"] for check in data["checks"]} == {
        "domain_intelligence",
        "url_obfuscation",
    }
    assert isinstance(data["findings"], list)
    assert "risk_score" not in data
    assert "verdict" not in data
