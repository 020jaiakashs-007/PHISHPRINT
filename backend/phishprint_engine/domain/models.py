from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class Finding(BaseModel):
    rule_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Literal["info", "low", "medium", "high"]
    confidence: float = Field(ge=0.0, le=1.0)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    evidence: list[str] = Field(min_length=1)
    recommended_action: str = Field(min_length=1)


class UnifiedFinding(Finding):
    source_engines: list[
        Literal["domain_intelligence", "url_obfuscation"]
    ] = Field(min_length=1)


class EngineCheck(BaseModel):
    engine: Literal["domain_intelligence", "url_obfuscation"]
    status: Literal[
        "completed_with_findings",
        "completed_no_findings",
        "unavailable",
    ]
    finding_count: int = Field(ge=0)
    unavailable_reason: Optional[Literal[
        "invalid_input",
        "input_too_long",
        "engine_failure",
    ]] = None
    error_type: Optional[str] = None


class AnalysisResult(BaseModel):
    analysis_id: UUID
    submitted_url: str
    normalized_url: Optional[str] = None
    analyzed_at: datetime
    input_status: Literal["valid", "invalid", "not_analyzed"] = "not_analyzed"
    input_errors: list[str] = Field(default_factory=list)
    normalization_notes: list[str] = Field(default_factory=list)
    checks: list[EngineCheck] = Field(default_factory=list)
    findings: list[UnifiedFinding] = Field(default_factory=list)
    engine_version: str = "0.1.0"
