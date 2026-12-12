"""Schemas for the versioned URL analysis API."""

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from phishprint_engine.application.risk_scoring import (
    ConfidenceAssessment,
    RiskClassification,
    RiskVerdict,
    ScoredFinding,
)
from phishprint_engine.domain.models import EngineCheck
from phishprint_engine.domain.url import MAX_URL_LENGTH


class URLAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(
        strict=True,
        min_length=1,
        max_length=MAX_URL_LENGTH,
        examples=["https://example.com/login"],
    )

    @field_validator("url")
    @classmethod
    def reject_blank_url(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("URL must not be blank")
        return value


class ErrorDetail(BaseModel):
    code: str
    message: str
    errors: list[str] = Field(default_factory=list)


class ErrorResponse(BaseModel):
    detail: ErrorDetail


class AnalysisResponse(BaseModel):
    analysis_id: UUID
    submitted_url: str
    normalized_url: Optional[str] = None
    input_status: Literal["valid"]
    analysis_status: Literal["completed", "inconclusive"]
    engine_results: list[EngineCheck]
    findings: list[ScoredFinding]
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_classification: RiskClassification
    verdict: RiskVerdict
    confidence: ConfidenceAssessment
    analyzed_at: datetime
    reasons: list[str]
    recommended_actions: list[str]
    limitations: list[str]
