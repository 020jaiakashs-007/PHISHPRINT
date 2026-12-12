from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from phishprint_engine.application.risk_scoring import (
    ConfidenceComponents,
    RiskClassification,
    RiskVerdict,
)

AnalysisStatus = Literal["completed", "inconclusive"]
EngineName = Literal["domain_intelligence", "url_obfuscation"]
EngineStatus = Literal[
    "completed_with_findings",
    "completed_no_findings",
    "unavailable",
]
FindingSeverity = Literal["info", "low", "medium", "high"]


class AnalysisHistorySummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analysis_id: UUID
    submitted_url: str
    normalized_url: Optional[str]
    risk_score: float
    risk_classification: RiskClassification
    verdict: RiskVerdict
    confidence_score: float
    confidence_level: Literal["LOW", "MEDIUM", "HIGH"]
    analysis_status: AnalysisStatus
    analyzed_at: datetime
    created_at: datetime


class AnalysisEngineCheckResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engine: EngineName
    status: EngineStatus
    finding_count: int
    unavailable_reason: Optional[
        Literal["invalid_input", "input_too_long", "engine_failure"]
    ]
    error_type: Optional[str]


class AnalysisFindingResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    position: int
    rule_id: str
    category: str
    severity: FindingSeverity
    confidence: float
    title: str
    description: str
    evidence: list[str]
    recommended_action: str
    source_engines: list[EngineName]
    severity_weight: float
    evidence_quality: float
    score_contribution: float
    duplicate_count: int
    aggregation_notes: list[str]


class AnalysisHistoryDetail(AnalysisHistorySummary):
    confidence_components: ConfidenceComponents
    reasons: list[str]
    recommended_actions: list[str]
    limitations: list[str]
    engine_checks: list[AnalysisEngineCheckResponse]
    findings: list[AnalysisFindingResponse]


class AnalysisHistoryListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AnalysisHistorySummary]
    total: int
    limit: int
    offset: int
