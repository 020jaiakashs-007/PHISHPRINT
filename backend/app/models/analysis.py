from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AnalysisRecord(Base):
    __tablename__ = "analysis_records"
    __table_args__ = (
        CheckConstraint(
            "length(submitted_url) <= 8192",
            name="ck_analysis_records_submitted_url_length",
        ),
        CheckConstraint(
            "normalized_url IS NULL OR length(normalized_url) <= 8192",
            name="ck_analysis_records_normalized_url_length",
        ),
        CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name="ck_analysis_records_risk_score",
        ),
        CheckConstraint(
            "risk_classification IN ('LOW RISK', 'MEDIUM RISK', 'HIGH RISK')",
            name="ck_analysis_records_risk_classification",
        ),
        CheckConstraint(
            "verdict IN ('LOW RISK', 'MEDIUM RISK', 'HIGH RISK', 'INCONCLUSIVE')",
            name="ck_analysis_records_verdict",
        ),
        CheckConstraint(
            "confidence_score >= 0 AND confidence_score <= 100",
            name="ck_analysis_records_confidence_score",
        ),
        CheckConstraint(
            "confidence_level IN ('LOW', 'MEDIUM', 'HIGH')",
            name="ck_analysis_records_confidence_level",
        ),
        CheckConstraint(
            "analysis_status IN ('completed', 'inconclusive')",
            name="ck_analysis_records_status",
        ),
        Index(
            "ix_analysis_records_user_created_at",
            "user_id",
            "created_at",
        ),
        Index(
            "ix_analysis_records_user_status_created_at",
            "user_id",
            "analysis_status",
            "created_at",
        ),
    )

    analysis_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    submitted_url: Mapped[str] = mapped_column(String(8192), nullable=False)
    normalized_url: Mapped[Optional[str]] = mapped_column(
        String(8192),
        nullable=True,
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_classification: Mapped[str] = mapped_column(String(32), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_level: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence_components: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
    )
    analysis_status: Mapped[str] = mapped_column(String(16), nullable=False)
    analyzed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        server_default=func.current_timestamp(),
    )
    reasons: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    recommended_actions: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSON, nullable=False)

    owner: Mapped["User"] = relationship(
        "User",
        back_populates="analyses",
    )
    engine_checks: Mapped[list[AnalysisEngineCheck]] = relationship(
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="AnalysisEngineCheck.id",
    )
    findings: Mapped[list[AnalysisFinding]] = relationship(
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="AnalysisFinding.position",
    )


class AnalysisEngineCheck(Base):
    __tablename__ = "analysis_engine_checks"
    __table_args__ = (
        CheckConstraint(
            "engine IN ('domain_intelligence', 'url_obfuscation')",
            name="ck_analysis_engine_checks_engine",
        ),
        CheckConstraint(
            "status IN ('completed_with_findings', 'completed_no_findings', 'unavailable')",
            name="ck_analysis_engine_checks_status",
        ),
        CheckConstraint(
            "unavailable_reason IS NULL OR unavailable_reason IN "
            "('invalid_input', 'input_too_long', 'engine_failure')",
            name="ck_analysis_engine_checks_unavailable_reason",
        ),
        CheckConstraint(
            "finding_count >= 0",
            name="ck_analysis_engine_checks_finding_count",
        ),
        UniqueConstraint(
            "analysis_id",
            "engine",
            name="uq_analysis_engine_checks_analysis_engine",
        ),
        Index("ix_analysis_engine_checks_analysis_id", "analysis_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("analysis_records.analysis_id", ondelete="CASCADE"),
        nullable=False,
    )
    engine: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False)
    unavailable_reason: Mapped[Optional[str]] = mapped_column(
        String(64),
        nullable=True,
    )
    error_type: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True,
    )

    analysis: Mapped[AnalysisRecord] = relationship(
        back_populates="engine_checks"
    )


class AnalysisFinding(Base):
    __tablename__ = "analysis_findings"
    __table_args__ = (
        CheckConstraint(
            "position >= 0",
            name="ck_analysis_findings_position",
        ),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high')",
            name="ck_analysis_findings_severity",
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_analysis_findings_confidence",
        ),
        CheckConstraint(
            "severity_weight >= 0 AND severity_weight <= 100",
            name="ck_analysis_findings_severity_weight",
        ),
        CheckConstraint(
            "evidence_quality >= 0 AND evidence_quality <= 1",
            name="ck_analysis_findings_evidence_quality",
        ),
        CheckConstraint(
            "score_contribution >= 0 AND score_contribution <= 100",
            name="ck_analysis_findings_score_contribution",
        ),
        CheckConstraint(
            "duplicate_count >= 0",
            name="ck_analysis_findings_duplicate_count",
        ),
        CheckConstraint(
            "length(rule_id) BETWEEN 1 AND 255",
            name="ck_analysis_findings_rule_id_length",
        ),
        CheckConstraint(
            "length(category) BETWEEN 1 AND 255",
            name="ck_analysis_findings_category_length",
        ),
        CheckConstraint(
            "length(title) BETWEEN 1 AND 1024",
            name="ck_analysis_findings_title_length",
        ),
        CheckConstraint(
            "length(description) BETWEEN 1 AND 8192",
            name="ck_analysis_findings_description_length",
        ),
        CheckConstraint(
            "length(recommended_action) BETWEEN 1 AND 4096",
            name="ck_analysis_findings_action_length",
        ),
        UniqueConstraint(
            "analysis_id",
            "position",
            name="uq_analysis_findings_analysis_position",
        ),
        Index("ix_analysis_findings_analysis_id", "analysis_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("analysis_records.analysis_id", ondelete="CASCADE"),
        nullable=False,
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    title: Mapped[str] = mapped_column(String(1024), nullable=False)
    description: Mapped[str] = mapped_column(String(8192), nullable=False)
    evidence: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    recommended_action: Mapped[str] = mapped_column(
        String(4096),
        nullable=False,
    )
    source_engines: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    severity_weight: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_quality: Mapped[float] = mapped_column(Float, nullable=False)
    score_contribution: Mapped[float] = mapped_column(Float, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(Integer, nullable=False)
    aggregation_notes: Mapped[list[str]] = mapped_column(JSON, nullable=False)

    analysis: Mapped[AnalysisRecord] = relationship(back_populates="findings")
