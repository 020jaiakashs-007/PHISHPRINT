from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

import pytest
from pydantic import ValidationError

from phishprint_engine.application.orchestration import URLAnalysisOrchestrator
from phishprint_engine.application.risk_scoring import (
    RiskScorer,
    RiskScoringConfig,
)
from phishprint_engine.domain.models import (
    AnalysisResult,
    EngineCheck,
    UnifiedFinding,
)

_ANALYSIS_ID = UUID("12345678-1234-5678-1234-567812345678")
_ANALYZED_AT = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _finding(
    rule_id: str = "domain.test_indicator",
    severity: str = "high",
    confidence: float = 0.9,
    evidence: list[str] | None = None,
    source_engines: list[str] | None = None,
) -> UnifiedFinding:
    return UnifiedFinding(
        rule_id=rule_id,
        category="test",
        severity=severity,
        confidence=confidence,
        title="Test indicator",
        description="A test indicator for risk scoring.",
        evidence=evidence if evidence is not None else ["hostname token"],
        recommended_action="Review the supporting evidence.",
        source_engines=source_engines or ["domain_intelligence"],
    )


def _analysis(
    findings: list[UnifiedFinding] | None = None,
    checks: list[EngineCheck] | None = None,
    input_status: str = "valid",
) -> AnalysisResult:
    findings = findings or []
    if checks is None:
        checks = []
        for engine in ("domain_intelligence", "url_obfuscation"):
            finding_count = sum(
                engine in finding.source_engines for finding in findings
            )
            checks.append(
                EngineCheck(
                    engine=engine,
                    status=(
                        "completed_with_findings"
                        if finding_count
                        else "completed_no_findings"
                    ),
                    finding_count=finding_count,
                )
            )
    return AnalysisResult(
        analysis_id=_ANALYSIS_ID,
        submitted_url="https://example.test/",
        normalized_url="https://example.test/",
        analyzed_at=_ANALYZED_AT,
        input_status=input_status,
        checks=checks,
        findings=findings,
    )


def test_clean_looking_url_with_complete_coverage_is_low_risk_not_declared_safe():
    assessment = RiskScorer().score(_analysis())

    assert assessment.risk_score == 0
    assert assessment.risk_classification == "LOW RISK"
    assert assessment.verdict == "LOW RISK"
    assert assessment.completed_checks == assessment.required_checks == 2
    assert assessment.confidence.level == "HIGH"
    assert any("not proof" in reason for reason in assessment.reasons)
    assert any(
        "not proof of safety" in action
        for action in assessment.recommended_actions
    )


@pytest.mark.parametrize(
    ("url", "expected_rule"),
    [
        (
            "https://раypal.example.com/login",
            "brand.possible_impersonation.paypal",
        ),
        (
            "https://example.com/a/%252e%252e/login",
            "obfuscation.double_encoded_content",
        ),
    ],
)
def test_suspicious_domain_and_obfuscation_results_are_scored(url, expected_rule):
    analysis = URLAnalysisOrchestrator().analyze(url)

    assessment = RiskScorer().score(analysis)

    assert expected_rule in {
        finding.rule_id for finding in assessment.scored_findings
    }
    assert assessment.risk_score > 0
    assert assessment.verdict != "INCONCLUSIVE"
    assert all(
        finding.evidence and finding.source_engines
        for finding in assessment.scored_findings
    )


def test_multiple_high_severity_findings_can_reach_high_risk():
    findings = [
        _finding("domain.high_one", source_engines=["domain_intelligence"]),
        _finding("obfuscation.high_two", source_engines=["url_obfuscation"]),
    ]

    assessment = RiskScorer().score(_analysis(findings))

    assert assessment.risk_score == 70
    assert assessment.risk_classification == "HIGH RISK"
    assert assessment.verdict == "HIGH RISK"
    assert all(item.score_contribution == 35 for item in assessment.scored_findings)


def test_duplicate_rule_ids_contribute_once_and_merge_sources_and_evidence():
    findings = [
        _finding(
            rule_id="shared.duplicate",
            evidence=["same evidence"],
            source_engines=["domain_intelligence"],
        ),
        _finding(
            rule_id="shared.duplicate",
            evidence=["same evidence"],
            source_engines=["url_obfuscation"],
        ),
    ]

    assessment = RiskScorer().score(_analysis(findings))

    assert assessment.risk_score == 35
    assert len(assessment.scored_findings) == 1
    merged = assessment.scored_findings[0]
    assert merged.duplicate_count == 1
    assert merged.evidence == ["same evidence"]
    assert merged.source_engines == ["domain_intelligence", "url_obfuscation"]
    assert merged.score_contribution == 35
    assert merged.aggregation_notes


def test_missing_engine_is_inconclusive_even_when_numeric_score_is_zero():
    assessment = RiskScorer().score(
        _analysis(
            checks=[
                EngineCheck(
                    engine="domain_intelligence",
                    status="completed_no_findings",
                    finding_count=0,
                )
            ]
        )
    )

    assert assessment.risk_score == 0
    assert assessment.risk_classification == "LOW RISK"
    assert assessment.verdict == "INCONCLUSIVE"
    assert assessment.is_provisional
    assert assessment.missing_checks == ["url_obfuscation"]
    assert assessment.confidence.components.analysis_coverage == 0.5


def test_engine_failure_is_unavailable_not_a_clean_check():
    def failing_engine(parsed_url):
        raise RuntimeError("internal detail")

    analysis = URLAnalysisOrchestrator(
        domain_engine=failing_engine,
        obfuscation_engine=lambda parsed_url: [],
        clock=lambda: _ANALYZED_AT,
        analysis_id_factory=lambda: _ANALYSIS_ID,
    ).analyze("https://example.test/")

    assessment = RiskScorer().score(analysis)

    assert assessment.verdict == "INCONCLUSIVE"
    assert assessment.unavailable_checks == ["domain_intelligence"]
    assert assessment.completed_checks == 1
    assert any("Unavailable required checks" in reason for reason in assessment.reasons)


def test_findings_without_meaningful_evidence_are_inconclusive():
    assessment = RiskScorer().score(
        _analysis([_finding(evidence=["  "])])
    )

    assert assessment.scored_findings[0].evidence_quality == 0
    assert assessment.scored_findings[0].score_contribution == 0
    assert assessment.risk_score == 0
    assert assessment.verdict == "INCONCLUSIVE"
    assert any("evidence" in reason.lower() for reason in assessment.reasons)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (29, "LOW RISK"),
        (30, "MEDIUM RISK"),
        (59, "MEDIUM RISK"),
        (60, "HIGH RISK"),
    ],
)
def test_configured_risk_threshold_boundaries(score, expected):
    config = RiskScoringConfig(
        severity_weights={
            "info": 0,
            "low": score,
            "medium": 30,
            "high": 50,
        },
        evidence_quality_factors=(1.0, 1.0, 1.0),
    )

    assessment = RiskScorer(config).score(
        _analysis([_finding(severity="low")])
    )

    assert assessment.risk_score == score
    assert assessment.risk_classification == expected
    assert assessment.verdict == expected


@pytest.mark.parametrize(
    ("finding_confidence", "expected_level"),
    [
        (0.599, "LOW"),
        (0.6, "MEDIUM"),
        (0.799, "MEDIUM"),
        (0.8, "HIGH"),
    ],
)
def test_confidence_band_boundaries_are_separate_from_risk_thresholds(
    finding_confidence,
    expected_level,
):
    config = RiskScoringConfig(
        evidence_quality_factors=(1.0, 1.0, 1.0),
        confidence_weights={
            "check_record_coverage": 0.0,
            "analysis_coverage": 0.0,
            "engine_availability": 0.0,
            "evidence_quality": 0.0,
            "finding_reliability": 1.0,
        },
    )
    assessment = RiskScorer(config).score(
        _analysis([_finding(severity="low", confidence=finding_confidence)])
    )

    assert assessment.confidence.level == expected_level
    assert assessment.risk_score == 15
    assert assessment.risk_classification == "LOW RISK"


def test_confidence_changes_do_not_change_risk_score():
    scorer = RiskScorer()
    less_confident = scorer.score(
        _analysis([_finding(confidence=0.2)])
    )
    more_confident = scorer.score(
        _analysis([_finding(confidence=0.9)])
    )

    assert less_confident.risk_score == more_confident.risk_score == 35
    assert less_confident.confidence.score < more_confident.confidence.score


def test_invalid_or_malformed_analysis_is_inconclusive_without_zero_score():
    scorer = RiskScorer()

    malformed = scorer.score({"analysis_id": "not-a-uuid"})
    invalid_input = scorer.score(
        URLAnalysisOrchestrator(
            clock=lambda: _ANALYZED_AT,
            analysis_id_factory=lambda: _ANALYSIS_ID,
        ).analyze("")
    )

    assert malformed.risk_score is None
    assert malformed.risk_classification is None
    assert malformed.verdict == "INCONCLUSIVE"
    assert invalid_input.input_status == "invalid"
    assert invalid_input.verdict == "INCONCLUSIVE"


def test_duplicate_check_records_and_inconsistent_counts_are_inconclusive():
    duplicate_checks = [
        EngineCheck(
            engine="domain_intelligence",
            status="completed_no_findings",
            finding_count=0,
        ),
        EngineCheck(
            engine="domain_intelligence",
            status="completed_no_findings",
            finding_count=0,
        ),
        EngineCheck(
            engine="url_obfuscation",
            status="completed_no_findings",
            finding_count=0,
        ),
    ]
    duplicate_check_assessment = RiskScorer().score(
        _analysis(checks=duplicate_checks)
    )
    inconsistent_assessment = RiskScorer().score(
        _analysis(
            checks=[
                EngineCheck(
                    engine="domain_intelligence",
                    status="completed_with_findings",
                    finding_count=0,
                ),
                EngineCheck(
                    engine="url_obfuscation",
                    status="completed_no_findings",
                    finding_count=0,
                ),
            ]
        )
    )

    assert duplicate_check_assessment.verdict == "INCONCLUSIVE"
    assert duplicate_check_assessment.duplicate_checks == ["domain_intelligence"]
    assert inconsistent_assessment.verdict == "INCONCLUSIVE"
    assert inconsistent_assessment.inconsistent_checks == ["domain_intelligence"]


def test_scoring_is_deterministic_and_does_not_make_network_requests(monkeypatch):
    def reject_request(*args, **kwargs):
        raise AssertionError("Risk scoring must not make network requests")

    monkeypatch.setattr("requests.sessions.Session.request", reject_request)
    analysis = _analysis(
        [
            _finding("domain.one", source_engines=["domain_intelligence"]),
            _finding("obfuscation.one", source_engines=["url_obfuscation"]),
        ]
    )
    scorer = RiskScorer()

    assert scorer.score(analysis) == scorer.score(analysis)


def test_invalid_scoring_configuration_is_rejected():
    with pytest.raises(ValidationError):
        RiskScoringConfig(
            medium_risk_threshold=60,
            high_risk_threshold=60,
        )
