"""Deterministic, evidence-based scoring of unified URL analysis results."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from math import isclose
from typing import Literal, Optional, Tuple, TypedDict
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from phishprint_engine.domain.models import (
    AnalysisResult,
    EngineCheck,
    UnifiedFinding,
)

Severity = Literal["info", "low", "medium", "high"]
RiskClassification = Literal["LOW RISK", "MEDIUM RISK", "HIGH RISK"]
RiskVerdict = Literal[
    "LOW RISK",
    "MEDIUM RISK",
    "HIGH RISK",
    "INCONCLUSIVE",
]

_REQUIRED_ENGINES = ("domain_intelligence", "url_obfuscation")
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}
_CONFIDENCE_COMPONENTS = (
    "check_record_coverage",
    "analysis_coverage",
    "engine_availability",
    "evidence_quality",
    "finding_reliability",
)


class _CheckState(TypedDict):
    missing: list[str]
    duplicate: list[str]
    unavailable: list[str]
    inconsistent: list[str]
    completed_count: int
    check_record_coverage: float
    analysis_coverage: float
    engine_availability: float


class RiskScoringConfig(BaseModel):
    """Validated, configurable scoring weights and classification thresholds."""

    model_config = ConfigDict(frozen=True)

    severity_weights: dict[Severity, float] = Field(
        default_factory=lambda: {
            "info": 0.0,
            "low": 15.0,
            "medium": 30.0,
            "high": 50.0,
        }
    )
    evidence_quality_factors: Tuple[float, float, float] = (0.7, 0.85, 1.0)
    medium_risk_threshold: int = Field(default=30, ge=1, le=99)
    high_risk_threshold: int = Field(default=60, ge=2, le=100)
    confidence_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "check_record_coverage": 0.15,
            "analysis_coverage": 0.35,
            "engine_availability": 0.15,
            "evidence_quality": 0.2,
            "finding_reliability": 0.15,
        }
    )
    confidence_medium_threshold: float = Field(default=60.0, ge=0.0, le=100.0)
    confidence_high_threshold: float = Field(default=80.0, ge=0.0, le=100.0)
    minimum_confidence_for_verdict: float = Field(
        default=60.0,
        ge=0.0,
        le=100.0,
    )
    minimum_evidence_quality_for_verdict: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
    )

    @model_validator(mode="after")
    def validate_scoring_config(self) -> "RiskScoringConfig":
        if self.medium_risk_threshold >= self.high_risk_threshold:
            raise ValueError(
                "medium_risk_threshold must be lower than high_risk_threshold"
            )
        if set(self.severity_weights) != set(_SEVERITY_ORDER):
            raise ValueError("severity_weights must configure all four severities")
        if any(
            not 0.0 <= weight <= 100.0
            for weight in self.severity_weights.values()
        ):
            raise ValueError("severity weights must be between 0 and 100")
        if any(
            not 0.0 <= factor <= 1.0
            for factor in self.evidence_quality_factors
        ):
            raise ValueError("evidence quality factors must be between 0 and 1")
        if tuple(sorted(self.evidence_quality_factors)) != (
            self.evidence_quality_factors
        ):
            raise ValueError("evidence quality factors must be non-decreasing")
        if set(self.confidence_weights) != set(_CONFIDENCE_COMPONENTS):
            raise ValueError("confidence_weights must configure all components")
        if any(
            not 0.0 <= weight <= 1.0
            for weight in self.confidence_weights.values()
        ):
            raise ValueError("confidence weights must be between 0 and 1")
        if not isclose(sum(self.confidence_weights.values()), 1.0, abs_tol=1e-9):
            raise ValueError("confidence weights must sum to 1")
        if (
            self.confidence_medium_threshold
            >= self.confidence_high_threshold
        ):
            raise ValueError(
                "confidence_medium_threshold must be lower than "
                "confidence_high_threshold"
            )
        return self


class ConfidenceComponents(BaseModel):
    check_record_coverage: float = Field(ge=0.0, le=1.0)
    analysis_coverage: float = Field(ge=0.0, le=1.0)
    engine_availability: float = Field(ge=0.0, le=1.0)
    evidence_quality: float = Field(ge=0.0, le=1.0)
    finding_reliability: float = Field(ge=0.0, le=1.0)


class ConfidenceAssessment(BaseModel):
    score: float = Field(ge=0.0, le=100.0)
    level: Literal["LOW", "MEDIUM", "HIGH"]
    components: ConfidenceComponents


class ScoredFinding(UnifiedFinding):
    severity_weight: float = Field(ge=0.0, le=100.0)
    evidence_quality: float = Field(ge=0.0, le=1.0)
    score_contribution: float = Field(ge=0.0, le=100.0)
    duplicate_count: int = Field(ge=0)
    aggregation_notes: list[str] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    analysis_id: Optional[UUID] = None
    input_status: Literal["valid", "invalid", "not_analyzed"]
    risk_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    risk_classification: Optional[RiskClassification] = None
    verdict: RiskVerdict
    confidence: ConfidenceAssessment
    scored_findings: list[ScoredFinding] = Field(default_factory=list)
    completed_checks: int = Field(ge=0)
    required_checks: int = Field(ge=1)
    missing_checks: list[str] = Field(default_factory=list)
    unavailable_checks: list[str] = Field(default_factory=list)
    duplicate_checks: list[str] = Field(default_factory=list)
    inconsistent_checks: list[str] = Field(default_factory=list)
    is_provisional: bool
    reasons: list[str] = Field(min_length=1)
    recommended_actions: list[str] = Field(min_length=1)


class RiskScorer:
    """Score findings separately from confidence and analysis completeness."""

    def __init__(self, config: Optional[RiskScoringConfig] = None) -> None:
        self.config = config or RiskScoringConfig()

    def score(
        self,
        analysis: AnalysisResult | Mapping[str, object],
    ) -> RiskAssessment:
        """Return an explainable assessment, including for incomplete results."""
        try:
            payload = (
                analysis.model_dump()
                if isinstance(analysis, AnalysisResult)
                else analysis
            )
            result = AnalysisResult.model_validate(payload)
        except (TypeError, ValueError):
            return self._invalid_result_assessment()

        scored_findings = self._score_findings(result.findings)
        check_state = self._inspect_checks(result)
        confidence = self._assess_confidence(scored_findings, check_state)
        risk_score = min(
            100.0,
            round(sum(item.score_contribution for item in scored_findings), 2),
        )
        classification = self._classify_score(risk_score)

        reasons = self._assessment_reasons(
            result,
            risk_score,
            classification,
            confidence,
            scored_findings,
            check_state,
        )
        conclusive = (
            result.input_status == "valid"
            and not check_state["missing"]
            and not check_state["unavailable"]
            and not check_state["duplicate"]
            and not check_state["inconsistent"]
            and confidence.score >= self.config.minimum_confidence_for_verdict
            and confidence.components.evidence_quality
            >= self.config.minimum_evidence_quality_for_verdict
        )
        verdict: RiskVerdict = classification if conclusive else "INCONCLUSIVE"
        recommended_actions = self._recommended_actions(
            scored_findings,
            verdict,
        )

        return RiskAssessment(
            analysis_id=result.analysis_id,
            input_status=result.input_status,
            risk_score=risk_score,
            risk_classification=classification,
            verdict=verdict,
            confidence=confidence,
            scored_findings=scored_findings,
            completed_checks=check_state["completed_count"],
            required_checks=len(_REQUIRED_ENGINES),
            missing_checks=check_state["missing"],
            unavailable_checks=check_state["unavailable"],
            duplicate_checks=check_state["duplicate"],
            inconsistent_checks=check_state["inconsistent"],
            is_provisional=not conclusive,
            reasons=reasons,
            recommended_actions=recommended_actions,
        )

    def _score_findings(
        self, findings: list[UnifiedFinding]
    ) -> list[ScoredFinding]:
        findings_by_rule: dict[str, list[UnifiedFinding]] = defaultdict(list)
        for finding in findings:
            findings_by_rule[finding.rule_id].append(finding)

        scored: list[ScoredFinding] = []
        for rule_id in sorted(findings_by_rule):
            duplicates = findings_by_rule[rule_id]
            representative = min(duplicates, key=_representative_key)
            severity = max(
                (finding.severity for finding in duplicates),
                key=lambda value: _SEVERITY_ORDER[value],
            )
            confidence = min(finding.confidence for finding in duplicates)
            evidence = sorted(
                {
                    item
                    for finding in duplicates
                    for item in finding.evidence
                }
            )
            sources = sorted(
                {
                    source
                    for finding in duplicates
                    for source in finding.source_engines
                }
            )
            evidence_quality = _evidence_quality(
                evidence,
                self.config.evidence_quality_factors,
            )
            severity_weight = self.config.severity_weights[severity]
            contribution = round(severity_weight * evidence_quality, 2)

            aggregation_notes: list[str] = []
            if len(duplicates) > 1:
                aggregation_notes.append(
                    f"Grouped {len(duplicates)} findings by rule ID; "
                    "the rule contributes to the score once."
                )
            if len({item.severity for item in duplicates}) > 1:
                aggregation_notes.append(
                    "Conflicting severities were resolved using the highest "
                    "severity for scoring."
                )
            if len({item.confidence for item in duplicates}) > 1:
                aggregation_notes.append(
                    "Conflicting confidence values were resolved using the "
                    "lowest value for reliability assessment."
                )

            scored.append(
                ScoredFinding.model_validate(
                    {
                        **representative.model_dump(),
                        "severity": severity,
                        "confidence": confidence,
                        "evidence": evidence,
                        "source_engines": sources,
                        "severity_weight": severity_weight,
                        "evidence_quality": evidence_quality,
                        "score_contribution": contribution,
                        "duplicate_count": len(duplicates) - 1,
                        "aggregation_notes": aggregation_notes,
                    }
                )
            )

        return sorted(
            scored,
            key=lambda item: (
                -_SEVERITY_ORDER[item.severity],
                item.rule_id,
            ),
        )

    def _inspect_checks(self, result: AnalysisResult) -> _CheckState:
        records: dict[str, list[EngineCheck]] = {
            engine: [] for engine in _REQUIRED_ENGINES
        }
        for check in result.checks:
            if check.engine in records:
                records[check.engine].append(check)

        missing = [
            engine for engine in _REQUIRED_ENGINES if not records[engine]
        ]
        duplicate = [
            engine for engine in _REQUIRED_ENGINES if len(records[engine]) > 1
        ]
        unavailable = [
            engine
            for engine in _REQUIRED_ENGINES
            if len(records[engine]) == 1
            and records[engine][0].status == "unavailable"
        ]
        inconsistent: list[str] = []
        valid_record_engines: list[str] = []
        completed: list[str] = []

        for engine in _REQUIRED_ENGINES:
            if len(records[engine]) != 1:
                continue
            check = records[engine][0]
            has_engine_findings = any(
                engine in finding.source_engines for finding in result.findings
            )
            inconsistent_status = (
                (
                    check.status == "completed_with_findings"
                    and (check.finding_count == 0 or not has_engine_findings)
                )
                or (
                    check.status == "completed_no_findings"
                    and (check.finding_count != 0 or has_engine_findings)
                )
                or (
                    check.status == "unavailable"
                    and (
                        check.finding_count != 0
                        or check.unavailable_reason is None
                        or has_engine_findings
                    )
                )
                or (
                    check.status != "unavailable"
                    and (
                        check.unavailable_reason is not None
                        or check.error_type is not None
                    )
                )
            )
            if inconsistent_status:
                inconsistent.append(engine)
                continue
            valid_record_engines.append(engine)
            if check.status != "unavailable":
                completed.append(engine)

        present_count = sum(bool(records[engine]) for engine in _REQUIRED_ENGINES)
        valid_record_count = len(valid_record_engines)
        completed_count = len(completed)
        return {
            "missing": missing,
            "duplicate": duplicate,
            "unavailable": unavailable,
            "inconsistent": inconsistent,
            "completed_count": completed_count,
            "check_record_coverage": present_count / len(_REQUIRED_ENGINES),
            "analysis_coverage": completed_count / len(_REQUIRED_ENGINES),
            "engine_availability": (
                completed_count / valid_record_count
                if valid_record_count
                else 0.0
            ),
        }

    def _assess_confidence(
        self,
        findings: list[ScoredFinding],
        check_state: _CheckState,
    ) -> ConfidenceAssessment:
        evidence_quality = (
            sum(item.evidence_quality for item in findings) / len(findings)
            if findings
            else 0.5
        )
        finding_reliability = (
            sum(item.confidence for item in findings) / len(findings)
            if findings
            else 0.5
        )
        components = ConfidenceComponents(
            check_record_coverage=check_state["check_record_coverage"],
            analysis_coverage=check_state["analysis_coverage"],
            engine_availability=check_state["engine_availability"],
            evidence_quality=evidence_quality,
            finding_reliability=finding_reliability,
        )
        component_values = components.model_dump()
        confidence_score = round(
            100.0
            * sum(
                self.config.confidence_weights[name] * component_values[name]
                for name in _CONFIDENCE_COMPONENTS
            ),
            1,
        )
        if confidence_score < self.config.confidence_medium_threshold:
            level = "LOW"
        elif confidence_score < self.config.confidence_high_threshold:
            level = "MEDIUM"
        else:
            level = "HIGH"
        return ConfidenceAssessment(
            score=confidence_score,
            level=level,
            components=components,
        )

    def _classify_score(self, score: float) -> RiskClassification:
        if score < self.config.medium_risk_threshold:
            return "LOW RISK"
        if score < self.config.high_risk_threshold:
            return "MEDIUM RISK"
        return "HIGH RISK"

    def _assessment_reasons(
        self,
        result: AnalysisResult,
        score: float,
        classification: RiskClassification,
        confidence: ConfidenceAssessment,
        findings: list[ScoredFinding],
        check_state: _CheckState,
    ) -> list[str]:
        reasons = [
            (
                f"Risk score {score:.2f} maps to {classification}; "
                f"configured boundaries are {self.config.medium_risk_threshold} "
                f"and {self.config.high_risk_threshold}."
            )
        ]
        if result.input_status != "valid":
            reasons.append(
                "Input validation was not successful; a definitive verdict "
                "cannot be supported."
            )
        if check_state["missing"]:
            reasons.append(
                "Missing required checks: "
                + ", ".join(check_state["missing"])
                + "."
            )
        if check_state["unavailable"]:
            reasons.append(
                "Unavailable required checks: "
                + ", ".join(check_state["unavailable"])
                + "."
            )
        if check_state["duplicate"]:
            reasons.append(
                "Duplicate check records make coverage ambiguous: "
                + ", ".join(check_state["duplicate"])
                + "."
            )
        if check_state["inconsistent"]:
            reasons.append(
                "Inconsistent check state or finding counts: "
                + ", ".join(check_state["inconsistent"])
                + "."
            )
        if confidence.score < self.config.minimum_confidence_for_verdict:
            reasons.append(
                f"Confidence {confidence.score:.1f} is below the configured "
                f"minimum {self.config.minimum_confidence_for_verdict:.1f}."
            )
        if (
            confidence.components.evidence_quality
            < self.config.minimum_evidence_quality_for_verdict
        ):
            reasons.append(
                "Available finding evidence does not meet the configured "
                "minimum quality."
            )
        if findings:
            reasons.extend(
                f"{item.rule_id} contributes {item.score_contribution:.2f} "
                f"points ({item.severity} severity, evidence quality "
                f"{item.evidence_quality:.2f})."
                for item in findings
            )
        else:
            reasons.append(
                "No configured indicators were reported; this is not proof "
                "that the URL or website is legitimate."
            )
        if (
            result.input_status == "valid"
            and not check_state["missing"]
            and not check_state["unavailable"]
            and not check_state["duplicate"]
            and not check_state["inconsistent"]
            and confidence.score >= self.config.minimum_confidence_for_verdict
            and confidence.components.evidence_quality
            >= self.config.minimum_evidence_quality_for_verdict
        ):
            reasons.append(
                "Required analysis coverage and evidence are sufficient for "
                "the stated risk classification."
            )
        else:
            reasons.append(
                "The final verdict is INCONCLUSIVE; the numeric score is "
                "provisional and must not be treated as a clean result."
            )
        return reasons

    @staticmethod
    def _recommended_actions(
        findings: list[ScoredFinding],
        verdict: RiskVerdict,
    ) -> list[str]:
        actions = list(
            dict.fromkeys(item.recommended_action for item in findings)
        )
        if verdict == "INCONCLUSIVE":
            actions.append(
                "Resolve missing or unavailable checks and review the input "
                "before relying on a risk classification."
            )
        if not findings:
            actions.append(
                "No configured indicators were found; independently verify "
                "unexpected destinations because absence of findings is not "
                "proof of safety."
            )
        if verdict == "HIGH RISK":
            actions.append(
                "Avoid interacting with the URL until it has been reviewed."
            )
        if not actions:
            actions.append(
                "Use the findings and evidence to guide further investigation."
            )
        return list(dict.fromkeys(actions))

    @staticmethod
    def _invalid_result_assessment() -> RiskAssessment:
        components = ConfidenceComponents(
            check_record_coverage=0.0,
            analysis_coverage=0.0,
            engine_availability=0.0,
            evidence_quality=0.0,
            finding_reliability=0.0,
        )
        return RiskAssessment(
            input_status="not_analyzed",
            risk_score=None,
            risk_classification=None,
            verdict="INCONCLUSIVE",
            confidence=ConfidenceAssessment(
                score=0.0,
                level="LOW",
                components=components,
            ),
            scored_findings=[],
            completed_checks=0,
            required_checks=len(_REQUIRED_ENGINES),
            missing_checks=list(_REQUIRED_ENGINES),
            unavailable_checks=[],
            duplicate_checks=[],
            inconsistent_checks=[],
            is_provisional=True,
            reasons=[
                "Analysis result failed schema validation; scoring could not "
                "be performed."
            ],
            recommended_actions=[
                "Provide a valid unified analysis result with explicit engine "
                "check states before relying on an assessment."
            ],
        )


def _evidence_quality(
    evidence: list[str],
    factors: Tuple[float, float, float],
) -> float:
    unique_nonempty = {item for item in evidence if item.strip()}
    if not unique_nonempty:
        return 0.0
    if len(unique_nonempty) == 1:
        return factors[0]
    if len(unique_nonempty) == 2:
        return factors[1]
    return factors[2]


def _representative_key(finding: UnifiedFinding) -> tuple[object, ...]:
    return (
        -_SEVERITY_ORDER[finding.severity],
        -finding.confidence,
        finding.category,
        finding.title,
        finding.description,
        finding.recommended_action,
        tuple(sorted(finding.evidence)),
        tuple(sorted(finding.source_engines)),
    )
